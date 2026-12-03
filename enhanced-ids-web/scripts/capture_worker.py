"""
Standalone live packet-capture worker process.

Runs in an isolated process so packet-capture privileges (Linux CAP_NET_RAW/CAP_NET_ADMIN
or root; Windows Npcap) are never needed by the FastAPI HTTP server process itself.

Pipeline:
  AsyncSniffer -> FlowSession (FIN/RST or idle/max timeout) -> 1s / 64-flow micro-batches -> JSON lines on stdout
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import time
from typing import Any, Dict, List

from cicflowmeter.flow_session import FlowSession
from scapy.all import AsyncSniffer


class StreamingFlowSession(FlowSession):
    """FlowSession subclass that flushes finished flows (FIN/RST or timeout) into a thread-safe queue."""

    def __init__(self, flow_timeout: float = 5.0, max_flow_duration: float = 30.0) -> None:
        self._flow_timeout = flow_timeout
        self._max_flow_duration = max_flow_duration
        self._finished_lock = threading.Lock()
        self._finished_flows: List[Dict[str, Any]] = []
        super().__init__(output_mode="csv", output=os.devnull, verbose=False)

    def _emit_flow_dict(self, flow) -> None:
        data = flow.get_data(None)
        with self._finished_lock:
            self._finished_flows.append(data)

    def process(self, pkt):
        super().process(pkt)
        # Check if TCP FIN or RST finished a flow right away
        if pkt.haslayer("TCP"):
            flags = str(pkt["TCP"].flags)
            if "F" in flags or "R" in flags:
                self.flush_expired(now_ts=float(pkt.time), only_fin=True)

    def flush_expired(self, now_ts: float | None = None, only_fin: bool = False) -> List[Dict[str, Any]]:
        now = time.time() if now_ts is None else now_ts
        to_emit = []
        with self._lock:
            keys = list(self.flows.keys())
            for k in keys:
                flow = self.flows.get(k)
                if flow is None:
                    continue
                idle_sec = now - float(flow.latest_timestamp)
                dur_sec = float(flow.duration)
                has_fin = any(
                    "TCP" in p and ("F" in str(p["TCP"].flags) or "R" in str(p["TCP"].flags))
                    for p, _ in flow.packets
                )
                expired = (
                    (now_ts is None and not only_fin and idle_sec >= self._flow_timeout)
                    or dur_sec >= self._max_flow_duration
                    or has_fin
                )
                if only_fin and not has_fin:
                    continue
                if expired or now_ts == -1.0:
                    to_emit.append(flow)
                    del self.flows[k]

        for flow in to_emit:
            self._emit_flow_dict(flow)

        with self._finished_lock:
            batch = self._finished_flows[:]
            self._finished_flows.clear()
        return batch


def _watch_stdin_eof(stop_event: threading.Event) -> None:
    try:
        while not stop_event.is_set():
            chunk = sys.stdin.read(1)
            if chunk == "":
                stop_event.set()
                break
    except Exception:
        stop_event.set()


def run_capture(
    interface: str,
    flow_timeout: float,
    batch_interval: float,
    max_batch: int,
    stdin_stop: bool = False,
) -> int:
    stop_event = threading.Event()

    def _handle_sig(_signum, _frame):
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)
    if stdin_stop:
        threading.Thread(target=_watch_stdin_eof, args=(stop_event,), daemon=True).start()

    session = StreamingFlowSession(flow_timeout=flow_timeout)
    sniffer = AsyncSniffer(iface=interface, session=session, store=False)
    try:
        sniffer.start()
    except (PermissionError, OSError) as exc:
        hint = (
            "On Windows install Npcap (WinPcap API-compatible Mode) and run as Administrator."
            if os.name == "nt"
            else "On Linux grant CAP_NET_RAW+CAP_NET_ADMIN or run worker as root."
        )
        print(
            json.dumps(
                {
                    "error": f"Insufficient packet-capture privileges on '{interface}': {exc}. {hint}"
                }
            ),
            flush=True,
        )
        return 2
    except Exception as exc:
        print(json.dumps({"error": f"Failed to start capture on '{interface}': {exc}"}), flush=True)
        return 3

    print(json.dumps({"status": "started", "interface": interface}), flush=True)

    try:
        while not stop_event.is_set():
            stop_event.wait(batch_interval)
            if stop_event.is_set():
                break
            batch = session.flush_expired(now_ts=time.time())
            if batch:
                for start in range(0, len(batch), max_batch):
                    print(json.dumps({"flows": batch[start : start + max_batch]}, default=float), flush=True)
    finally:
        try:
            sniffer.stop()
        except Exception:
            pass
        remaining = session.flush_expired(now_ts=-1.0)
        if remaining:
            for start in range(0, len(remaining), max_batch):
                print(json.dumps({"flows": remaining[start : start + max_batch]}, default=float), flush=True)

    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Live packet-capture worker emitting cicflowmeter micro-batches.")
    parser.add_argument("--interface", required=True, help="Network interface to sniff (e.g. eth0, wlan0).")
    parser.add_argument("--flow-timeout", type=float, default=5.0, help="Idle seconds before flushing a flow.")
    parser.add_argument("--batch-interval", type=float, default=1.0, help="Micro-batch emit interval in seconds.")
    parser.add_argument("--max-batch", type=int, default=64, help="Max flows per micro-batch.")
    parser.add_argument(
        "--stdin-stop",
        action="store_true",
        help="Stop capture cleanly on stdin EOF (cross-platform parent process shutdown).",
    )
    args = parser.parse_args()
    sys.exit(
        run_capture(
            args.interface,
            args.flow_timeout,
            args.batch_interval,
            args.max_batch,
            stdin_stop=args.stdin_stop,
        )
    )


if __name__ == "__main__":
    main()
