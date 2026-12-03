"""
Live capture & Replay orchestrator sharing the exact Detector.predict_df() -> alerts -> WebSocket path.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
import tempfile
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

import pandas as pd
from fastapi import WebSocket
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ml_core import (
    ATTRIBUTION_SHAP_GRADIENT,
    Detector,
    normalise_attribution_method,
    read_csv_auto,
)
from scripts.check_extractor_parity import compute_feature_drift
from scripts.extract_pcap import extract_pcap_to_csv
from scripts.feature_mapping import map_cicflowmeter_df

from ..models import AppSetting
from .alert_service import load_severity_rules, upsert_alerts_for_flagged_flows

logger = logging.getLogger(__name__)

_PROJECT_WEB_ROOT = Path(__file__).resolve().parent.parent.parent


def list_network_interfaces() -> List[Dict[str, Any]]:
    interfaces: List[Dict[str, Any]] = []
    sys_net = Path("/sys/class/net")
    if sys_net.is_dir():
        for entry in sorted(sys_net.iterdir()):
            operstate_path = entry / "operstate"
            is_up = True
            if operstate_path.is_file():
                state = operstate_path.read_text(encoding="utf-8", errors="ignore").strip().lower()
                is_up = state in ("up", "unknown")
            interfaces.append({"name": entry.name, "label": entry.name, "is_up": is_up})
        return interfaces

    try:
        from scapy.all import conf, get_if_list

        if getattr(conf, "ifaces", None):
            for iface in conf.ifaces.values():
                net_name = str(getattr(iface, "network_name", "") or iface)
                if not net_name:
                    continue
                friendly = str(getattr(iface, "name", "") or getattr(iface, "description", "") or net_name).strip()
                desc = str(getattr(iface, "description", "") or "").strip()
                label = f"{friendly} - {desc}" if desc and desc != friendly else friendly
                try:
                    is_up = bool(iface.is_valid())
                except Exception:
                    is_up = True
                interfaces.append({"name": net_name, "label": label, "is_up": is_up})
            if interfaces:
                return interfaces

        for name in get_if_list():
            s = str(name)
            interfaces.append({"name": s, "label": s, "is_up": True})
    except Exception:
        pass
    return interfaces


def check_live_capture_capability() -> Tuple[bool, str]:
    if os.name == "nt":
        try:
            from scapy.all import conf

            if not getattr(conf, "use_pcap", False):
                return (
                    False,
                    "Npcap/WinPcap not detected on Windows. Install Npcap with WinPcap API-compatible Mode enabled (or use Replay mode).",
                )
            driver = "Npcap" if getattr(conf, "use_npcap", False) else "WinPcap"
            return (
                True,
                f"{driver} packet driver detected. Run backend as Administrator if Npcap restricts adapter access to admins.",
            )
        except Exception as exc:
            return False, f"Windows packet capture check failed: {exc}"
    if os.geteuid() == 0:
        return True, "Running as root; AF_PACKET raw socket capture available."
    try:
        import socket

        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        s.close()
        return True, "Raw packet socket capability (CAP_NET_RAW) detected."
    except PermissionError:
        return (
            False,
            "Unprivileged process (no CAP_NET_RAW/root). Live sniffing needs capabilities/root on Linux or Npcap on Windows; Replay mode works without privileges.",
        )
    except Exception as exc:
        return False, f"Raw capture check note: {exc}"


def discover_replay_sources() -> List[Dict[str, str]]:
    candidates = [
        (
            "parity_fixture",
            "Backend Parity Fixture CSV (300 flows)",
            "csv",
            _PROJECT_WEB_ROOT / "backend_artifacts" / "parity_fixture_input.csv",
        ),
    ]
    env_csv = os.environ.get("EIDS_REPLAY_CSV_PATH", "").strip()
    if env_csv:
        candidates.append(("custom_csv", Path(env_csv).name, "csv", Path(env_csv)))
    env_pcap = os.environ.get("EIDS_REPLAY_PCAP_PATH", "").strip()
    if env_pcap:
        candidates.append(("custom_pcap", Path(env_pcap).name, "pcap", Path(env_pcap)))

    available = []
    for sid, label, stype, path in candidates:
        if path.is_file() and path.stat().st_size > 0:
            available.append({"id": sid, "label": label, "source_type": stype, "_path": str(path)})
    return available


class LiveCaptureManager:
    def __init__(
        self,
        detector: Detector,
        session_factory: async_sessionmaker[AsyncSession],
        inference_semaphore: asyncio.Semaphore,
        training_stats_path: Path,
    ) -> None:
        self._detector = detector
        self._session_factory = session_factory
        self._inference_semaphore = inference_semaphore
        self._training_stats_path = training_stats_path

        self._ws_clients: Set[WebSocket] = set()
        self._worker_task: Optional[asyncio.Task] = None
        self._worker_proc: Optional[asyncio.subprocess.Process] = None
        self._stop_event = asyncio.Event()

        self.running: bool = False
        self.mode: Optional[str] = None
        self.interface: Optional[str] = None
        self.replay_source: Optional[str] = None
        self.rate_fps: float = 0.0
        self.total_flows_processed: int = 0
        self.total_flagged_flows: int = 0
        self.current_fps: float = 0.0
        self.last_error: Optional[str] = None
        self.started_at: Optional[datetime] = None
        self.drift_warning: Optional[Dict[str, Any]] = None

        self._fps_history: Deque[Dict[str, Any]] = deque(maxlen=60)
        self._recent_flows: Deque[Dict[str, Any]] = deque(maxlen=100)
        self._recent_flow_inputs: Dict[str, pd.DataFrame] = {}
        self._drift_window: Deque[pd.DataFrame] = deque(maxlen=15)

    def add_ws(self, ws: WebSocket) -> None:
        self._ws_clients.add(ws)

    def remove_ws(self, ws: WebSocket) -> None:
        self._ws_clients.discard(ws)

    async def broadcast(self, payload: Dict[str, Any]) -> None:
        if not self._ws_clients:
            return
        msg = json.dumps(payload, default=str)
        dead: List[WebSocket] = []
        for ws in list(self._ws_clients):
            try:
                await ws.send_text(msg)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._ws_clients.discard(ws)

    def get_status(self) -> Dict[str, Any]:
        return {
            "running": self.running,
            "mode": self.mode,
            "interface": self.interface,
            "replay_source": self.replay_source,
            "rate_fps": self.rate_fps,
            "total_flows_processed": self.total_flows_processed,
            "total_flagged_flows": self.total_flagged_flows,
            "current_fps": round(self.current_fps, 2),
            "last_error": self.last_error,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "drift_warning": self.drift_warning,
            "fps_history": list(self._fps_history),
            "recent_flows": list(self._recent_flows),
        }

    async def start(
        self,
        mode: str,
        interface: Optional[str] = None,
        replay_source: Optional[str] = "parity_fixture",
        rate_fps: float = 10.0,
        loop: bool = False,
        custom_replay_path: Optional[Path] = None,
    ) -> Dict[str, Any]:
        await self.stop()
        self._stop_event = asyncio.Event()
        self.running = True
        self.mode = mode
        self.interface = interface
        self.replay_source = replay_source
        self.rate_fps = rate_fps
        self.total_flows_processed = 0
        self.total_flagged_flows = 0
        self.current_fps = 0.0
        self.last_error = None
        self.started_at = datetime.now(timezone.utc)
        self.drift_warning = None
        self._fps_history.clear()
        self._recent_flows.clear()
        self._recent_flow_inputs.clear()
        self._drift_window.clear()

        if mode == "replay":
            source_path, source_type = self._resolve_replay_source(replay_source, custom_replay_path)
            self._worker_task = asyncio.create_task(
                self._run_replay_loop(source_path, source_type, rate_fps, loop)
            )
        elif mode == "live":
            if not interface:
                self.running = False
                raise ValueError("Network interface is required for live capture mode.")
            self._worker_task = asyncio.create_task(self._run_live_worker(interface))
        else:
            self.running = False
            raise ValueError(f"Unsupported capture mode: {mode}")

        await self.broadcast({"type": "status", "data": self.get_status()})
        return self.get_status()

    async def stop(self) -> Dict[str, Any]:
        self._stop_event.set()
        if self._worker_proc and self._worker_proc.returncode is None:
            if self._worker_proc.stdin is not None:
                try:
                    self._worker_proc.stdin.close()
                except Exception:
                    pass
            try:
                await asyncio.wait_for(self._worker_proc.wait(), timeout=3.0)
            except asyncio.TimeoutError:
                try:
                    self._worker_proc.terminate()
                    await asyncio.wait_for(self._worker_proc.wait(), timeout=2.0)
                except asyncio.TimeoutError:
                    self._worker_proc.kill()
        self._worker_proc = None

        if self._worker_task and not self._worker_task.done():
            self._worker_task.cancel()
            try:
                await self._worker_task
            except asyncio.CancelledError:
                pass
        self._worker_task = None

        self.running = False
        self.current_fps = 0.0
        await self.broadcast({"type": "status", "data": self.get_status()})
        return self.get_status()

    def _resolve_replay_source(
        self, replay_source: Optional[str], custom_path: Optional[Path]
    ) -> Tuple[Path, str]:
        if custom_path is not None and custom_path.is_file():
            stype = "pcap" if custom_path.suffix.lower() in (".pcap", ".pcapng") else "csv"
            return custom_path, stype
        sources = {s["id"]: s for s in discover_replay_sources()}
        if replay_source and replay_source in sources:
            item = sources[replay_source]
            return Path(item["_path"]), item["source_type"]
        if sources:
            first = next(iter(sources.values()))
            return Path(first["_path"]), first["source_type"]
        raise FileNotFoundError("No replay source files found.")

    async def _run_replay_loop(
        self, source_path: Path, source_type: str, rate_fps: float, loop: bool
    ) -> None:
        try:
            if source_type == "pcap":
                with tempfile.TemporaryDirectory(prefix="eids_replay_pcap_") as td:
                    raw_csv = Path(td) / "replay_flows.csv"
                    n_flows = await asyncio.to_thread(extract_pcap_to_csv, source_path, raw_csv)
                    if n_flows == 0:
                        raise RuntimeError(f"No flows extracted from {source_path.name}")
                    raw_df = await asyncio.to_thread(read_csv_auto, raw_csv)
                    df = map_cicflowmeter_df(raw_df, spec=self._detector.spec)
            else:
                df = await asyncio.to_thread(read_csv_auto, source_path, nrows=10_000)

            batch_size = max(1, min(64, round(rate_fps)))
            interval = batch_size / max(0.5, rate_fps)

            while not self._stop_event.is_set():
                for start in range(0, len(df), batch_size):
                    if self._stop_event.is_set():
                        break
                    t0 = time.monotonic()
                    batch_df = df.iloc[start : start + batch_size].copy()
                    # Refresh replay timestamp if Timestamp absent so 5m alert buckets work cleanly
                    if "Timestamp" not in batch_df.columns:
                        batch_df["Timestamp"] = datetime.now(timezone.utc).isoformat()
                    await self._process_live_batch(batch_df, check_drift=(source_type == "pcap"))
                    elapsed = time.monotonic() - t0
                    sleep_s = max(0.05, interval - elapsed)
                    try:
                        await asyncio.wait_for(self._stop_event.wait(), timeout=sleep_s)
                    except asyncio.TimeoutError:
                        pass
                if not loop:
                    break
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.exception("Replay loop error")
            self.last_error = str(exc)
        finally:
            self.running = False
            self.current_fps = 0.0
            await self.broadcast({"type": "status", "data": self.get_status()})

    async def _run_live_worker(self, interface: str) -> None:
        worker_script = _PROJECT_WEB_ROOT / "scripts" / "capture_worker.py"
        try:
            self._worker_proc = await asyncio.create_subprocess_exec(
                sys.executable,
                str(worker_script),
                "--interface",
                interface,
                "--batch-interval",
                "1.0",
                "--max-batch",
                "64",
                "--stdin-stop",
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            assert self._worker_proc.stdout is not None
            while not self._stop_event.is_set():
                line_bytes = await self._worker_proc.stdout.readline()
                if not line_bytes:
                    break
                line = line_bytes.decode("utf-8", errors="ignore").strip()
                if not line:
                    continue
                msg = json.loads(line)
                if "error" in msg:
                    self.last_error = str(msg["error"])
                    break
                if "flows" in msg and msg["flows"]:
                    raw_df = pd.DataFrame(msg["flows"])
                    mapped_df = map_cicflowmeter_df(raw_df, spec=self._detector.spec)
                    await self._process_live_batch(mapped_df, check_drift=True)

            rc = await self._worker_proc.wait()
            if rc != 0 and not self.last_error and not self._stop_event.is_set():
                stderr_txt = ""
                if self._worker_proc.stderr:
                    stderr_txt = (await self._worker_proc.stderr.read()).decode("utf-8", errors="ignore")
                self.last_error = f"Capture worker exited ({rc}): {stderr_txt.strip()[:400]}"
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.exception("Live capture worker error")
            self.last_error = str(exc)
        finally:
            self.running = False
            self.current_fps = 0.0
            await self.broadcast({"type": "status", "data": self.get_status()})

    async def _process_live_batch(self, batch_df: pd.DataFrame, check_drift: bool = False) -> None:
        t0 = time.monotonic()
        async with self._session_factory() as session:
            setting = await session.get(AppSetting, 1)
            benign_boost = float(setting.benign_boost) if setting else 1.0
            drift_z = float(setting.drift_z_threshold) if setting else 1.0
            attr_method = normalise_attribution_method(
                getattr(setting, "attribution_method", None) if setting else None
            )
            rules = load_severity_rules(setting)

        max_explain = 16 if attr_method == ATTRIBUTION_SHAP_GRADIENT else None
        async with self._inference_semaphore:
            pred_df = await asyncio.to_thread(
                self._detector.predict_df,
                batch_df,
                benign_boost,
                None,
                max_explain,
                attr_method,
            )

        n = len(pred_df)
        flagged_n = int(pred_df["flagged"].sum())
        self.total_flows_processed += n
        self.total_flagged_flows += flagged_n

        # Compute instantaneous batch FPS
        dt = max(0.1, time.monotonic() - t0)
        fps_now = min(self.rate_fps if self.mode == "replay" else (n / dt), n / dt)
        self.current_fps = round(fps_now, 2)
        now_iso = datetime.now(timezone.utc).isoformat()
        self._fps_history.append(
            {
                "timestamp": now_iso,
                "flows_per_sec": round(n / max(dt, 0.25), 2),
                "flagged_per_sec": round(flagged_n / max(dt, 0.25), 2),
            }
        )

        # Rolling drift check against training_feature_stats.csv
        if check_drift and self._training_stats_path.is_file():
            self._drift_window.append(batch_df)
            combined = pd.concat(list(self._drift_window), ignore_index=True)
            self.drift_warning = compute_feature_drift(
                combined,
                stats_path=self._training_stats_path,
                z_threshold=drift_z,
                detector=self._detector,
            )

        def _col_val(col_names: tuple[str, ...]) -> List[Optional[str]]:
            lower_map = {c.strip().lower(): c for c in pred_df.columns}
            for cname in col_names:
                if cname in lower_map:
                    vals = pred_df[lower_map[cname]].tolist()
                    return [None if (v is None or pd.isna(v)) else str(v) for v in vals]
            return [None] * n

        def _port_val(col_names: tuple[str, ...]) -> List[Optional[int]]:
            lower_map = {c.strip().lower(): c for c in pred_df.columns}
            for cname in col_names:
                if cname in lower_map:
                    out: List[Optional[int]] = []
                    for v in pred_df[lower_map[cname]].tolist():
                        try:
                            out.append(None if (v is None or pd.isna(v)) else int(float(v)))
                        except (ValueError, TypeError):
                            out.append(None)
                    return out
            return [None] * n

        flow_ids = _col_val(("flow id",))
        src_ips = _col_val(("source ip", "src ip"))
        dst_ips = _col_val(("destination ip", "dst ip"))
        src_ports = _port_val(("source port", "src port"))
        dst_ports = _port_val(("destination port", "dst port"))
        timestamps = _col_val(("timestamp",))
        classes = pred_df["predicted_class"].tolist()
        scores = pred_df["attack_score"].tolist()
        confs = pred_df["confidence"].tolist()
        flagged_flags = pred_df["flagged"].tolist()
        top_feats = pred_df["top_features"].tolist()

        events: List[Dict[str, Any]] = []
        flagged_events: List[Dict[str, Any]] = []
        attr_label = str(pred_df.attrs.get("attribution_method") or "feature attribution (gradient x input)")
        for i in range(n):
            event_id = str(uuid.uuid4())
            ev = {
                "event_id": event_id,
                "flow_id": flow_ids[i],
                "source_ip": src_ips[i],
                "destination_ip": dst_ips[i],
                "source_port": src_ports[i],
                "destination_port": dst_ports[i],
                "timestamp": timestamps[i] or now_iso,
                "predicted_class": str(classes[i]),
                "attack_score": float(scores[i]),
                "confidence": float(confs[i]),
                "flagged": bool(flagged_flags[i]),
                "attribution_method": attr_label,
                "top_features": top_feats[i],
            }
            events.append(ev)
            if len(self._recent_flows) == self._recent_flows.maxlen:
                oldest = self._recent_flows[-1]
                oldest_id = oldest.get("event_id")
                if oldest_id:
                    self._recent_flow_inputs.pop(oldest_id, None)
            self._recent_flows.appendleft(ev)
            self._recent_flow_inputs[event_id] = batch_df.iloc[[i]].copy()
            if ev["flagged"]:
                flagged_events.append(ev)

        touched_alerts = []
        if flagged_events:
            async with self._session_factory() as session:
                touched = await upsert_alerts_for_flagged_flows(session, flagged_events, rules)
                for a in touched:
                    touched_alerts.append(
                        {
                            "id": a.id,
                            "bucket_start": a.bucket_start.isoformat(),
                            "source_ip": a.source_ip,
                            "destination_ip": a.destination_ip,
                            "predicted_class": a.predicted_class,
                            "severity": a.severity,
                            "status": a.status,
                            "flow_count": a.flow_count,
                            "max_attack_score": a.max_attack_score,
                            "advisory_action": a.advisory_action,
                        }
                    )

        await self.broadcast(
            {
                "type": "flow_batch",
                "data": {
                    "flows": events,
                    "alerts": touched_alerts,
                    "status": self.get_status(),
                },
            }
        )

    async def explain_live_flow_shap(self, event_id: str) -> Dict[str, Any]:
        """Compute KernelSHAP breakdown for a buffered recent live/replay flow."""
        row_df = self._recent_flow_inputs.get(event_id)
        if row_df is None:
            raise KeyError("Flow is no longer in the live memory buffer.")
        async with self._session_factory() as session:
            setting = await session.get(AppSetting, 1)
            benign_boost = float(setting.benign_boost) if setting else 1.0
        async with self._inference_semaphore:
            return await asyncio.to_thread(self._detector.explain_flow_shap, row_df, benign_boost)
