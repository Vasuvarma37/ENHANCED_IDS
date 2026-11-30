"""
Offline PCAP / PCAPNG flow extractor using Scapy + Python cicflowmeter.FlowSession.

Runs cleanly as an isolated subprocess so PCAP uploads cannot block or crash the API worker,
and works for both .pcap and .pcapng regardless of client file extension quirks.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from cicflowmeter.flow_session import FlowSession
from scapy.all import PcapNgReader, PcapReader


def _is_pcapng(path: Path) -> bool:
    with path.open("rb") as fh:
        magic = fh.read(4)
    return magic == b"\x0a\x0d\x0d\x0a"


def extract_pcap_to_csv(input_pcap: Path, output_csv: Path, max_packets: int = 0) -> int:
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    session = FlowSession(output_mode="csv", output=str(output_csv), verbose=False)
    reader_cls = PcapNgReader if _is_pcapng(input_pcap) else PcapReader

    count = 0
    with reader_cls(str(input_pcap)) as reader:
        for pkt in reader:
            session.process(pkt)
            count += 1
            if max_packets > 0 and count >= max_packets:
                break

    session.garbage_collect(None)
    try:
        del session.output_writer
    except Exception:
        pass

    if not output_csv.is_file():
        return 0
    with output_csv.open("r", encoding="utf-8", errors="ignore") as fh:
        lines = sum(1 for line in fh if line.strip())
    return max(0, lines - 1)


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract bidirectional CICFlowMeter flows from PCAP/PCAPNG.")
    parser.add_argument("--input", type=Path, required=True, help="Input .pcap or .pcapng path.")
    parser.add_argument("--output", type=Path, required=True, help="Output raw flow CSV path.")
    parser.add_argument("--max-packets", type=int, default=0, help="Optional cap on packets read (0 = unlimited).")
    args = parser.parse_args()

    if not args.input.is_file():
        print(f"Input file not found: {args.input}", file=sys.stderr)
        sys.exit(1)

    flows = extract_pcap_to_csv(args.input, args.output, max_packets=args.max_packets)
    if flows == 0:
        print("No TCP/UDP bidirectional flows extracted from PCAP.", file=sys.stderr)
        sys.exit(3)

    print(f"Extracted {flows} flows into {args.output}")


if __name__ == "__main__":
    main()
