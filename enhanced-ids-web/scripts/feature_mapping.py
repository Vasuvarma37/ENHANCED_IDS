"""
Canonical column mapping and unit alignment from Python `cicflowmeter` output to CICIDS2017
`spec.input_columns` + display ID columns.

Raises ExtractorMappingError loudly if any required `spec.input_columns` cannot be produced.
Never fabricates or zero-fills missing features.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from ml_core.spec import PreprocessingSpec


# Complete 1:1 mapping for all 77 required CICIDS2017 model input columns
CICFLOWMETER_TO_INPUT_COLUMNS: Dict[str, str] = {
    "dst_port": "Destination Port",
    "flow_duration": "Flow Duration",
    "tot_fwd_pkts": "Total Fwd Packets",
    "tot_bwd_pkts": "Total Backward Packets",
    "totlen_fwd_pkts": "Total Length of Fwd Packets",
    "totlen_bwd_pkts": "Total Length of Bwd Packets",
    "fwd_pkt_len_max": "Fwd Packet Length Max",
    "fwd_pkt_len_min": "Fwd Packet Length Min",
    "fwd_pkt_len_mean": "Fwd Packet Length Mean",
    "fwd_pkt_len_std": "Fwd Packet Length Std",
    "bwd_pkt_len_max": "Bwd Packet Length Max",
    "bwd_pkt_len_min": "Bwd Packet Length Min",
    "bwd_pkt_len_mean": "Bwd Packet Length Mean",
    "bwd_pkt_len_std": "Bwd Packet Length Std",
    "flow_byts_s": "Flow Bytes/s",
    "flow_pkts_s": "Flow Packets/s",
    "flow_iat_mean": "Flow IAT Mean",
    "flow_iat_std": "Flow IAT Std",
    "flow_iat_max": "Flow IAT Max",
    "flow_iat_min": "Flow IAT Min",
    "fwd_iat_tot": "Fwd IAT Total",
    "fwd_iat_mean": "Fwd IAT Mean",
    "fwd_iat_std": "Fwd IAT Std",
    "fwd_iat_max": "Fwd IAT Max",
    "fwd_iat_min": "Fwd IAT Min",
    "bwd_iat_tot": "Bwd IAT Total",
    "bwd_iat_mean": "Bwd IAT Mean",
    "bwd_iat_std": "Bwd IAT Std",
    "bwd_iat_max": "Bwd IAT Max",
    "bwd_iat_min": "Bwd IAT Min",
    "fwd_psh_flags": "Fwd PSH Flags",
    "bwd_psh_flags": "Bwd PSH Flags",
    "fwd_urg_flags": "Fwd URG Flags",
    "bwd_urg_flags": "Bwd URG Flags",
    "fwd_header_len": "Fwd Header Length",
    "bwd_header_len": "Bwd Header Length",
    "fwd_pkts_s": "Fwd Packets/s",
    "bwd_pkts_s": "Bwd Packets/s",
    "pkt_len_min": "Min Packet Length",
    "pkt_len_max": "Max Packet Length",
    "pkt_len_mean": "Packet Length Mean",
    "pkt_len_std": "Packet Length Std",
    "pkt_len_var": "Packet Length Variance",
    "fin_flag_cnt": "FIN Flag Count",
    "syn_flag_cnt": "SYN Flag Count",
    "rst_flag_cnt": "RST Flag Count",
    "psh_flag_cnt": "PSH Flag Count",
    "ack_flag_cnt": "ACK Flag Count",
    "urg_flag_cnt": "URG Flag Count",
    "cwr_flag_count": "CWE Flag Count",
    "ece_flag_cnt": "ECE Flag Count",
    "down_up_ratio": "Down/Up Ratio",
    "pkt_size_avg": "Average Packet Size",
    "fwd_seg_size_avg": "Avg Fwd Segment Size",
    "bwd_seg_size_avg": "Avg Bwd Segment Size",
    "fwd_byts_b_avg": "Fwd Avg Bytes/Bulk",
    "fwd_pkts_b_avg": "Fwd Avg Packets/Bulk",
    "fwd_blk_rate_avg": "Fwd Avg Bulk Rate",
    "bwd_byts_b_avg": "Bwd Avg Bytes/Bulk",
    "bwd_pkts_b_avg": "Bwd Avg Packets/Bulk",
    "bwd_blk_rate_avg": "Bwd Avg Bulk Rate",
    "subflow_fwd_pkts": "Subflow Fwd Packets",
    "subflow_fwd_byts": "Subflow Fwd Bytes",
    "subflow_bwd_pkts": "Subflow Bwd Packets",
    "subflow_bwd_byts": "Subflow Bwd Bytes",
    "init_fwd_win_byts": "Init_Win_bytes_forward",
    "init_bwd_win_byts": "Init_Win_bytes_backward",
    "fwd_act_data_pkts": "act_data_pkt_fwd",
    "fwd_seg_size_min": "min_seg_size_forward",
    "active_mean": "Active Mean",
    "active_std": "Active Std",
    "active_max": "Active Max",
    "active_min": "Active Min",
    "idle_mean": "Idle Mean",
    "idle_std": "Idle Std",
    "idle_max": "Idle Max",
    "idle_min": "Idle Min",
}

CICFLOWMETER_ID_COLUMNS: Dict[str, str] = {
    "src_ip": "Source IP",
    "dst_ip": "Destination IP",
    "src_port": "Source Port",
    "timestamp": "Timestamp",
}

# Python cicflowmeter emits these 16 columns in seconds; CICIDS2017 training data uses microseconds.
MICROSECOND_SCALED_COLUMNS: Tuple[str, ...] = (
    "Flow Duration",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
)


class ExtractorMappingError(ValueError):
    """Raised loudly when extractor output cannot produce all required spec.input_columns."""

    def __init__(self, missing_required: List[str], unmapped_sources: List[str]) -> None:
        self.missing_required = missing_required
        self.unmapped_sources = unmapped_sources
        super().__init__(
            f"Extractor output cannot produce {len(missing_required)} required column(s): "
            f"{missing_required} (missing extractor source keys: {unmapped_sources})"
        )


def validate_extractor_columns(
    raw_columns: List[str],
    spec: PreprocessingSpec,
) -> Tuple[Dict[str, str], List[str]]:
    """
    Determine which extractor columns map to `spec.input_columns`.
    Fails loudly with `ExtractorMappingError` if ANY required column is missing.
    """
    raw_set = {c.strip() for c in raw_columns}
    input_to_src = {dst: src for src, dst in CICFLOWMETER_TO_INPUT_COLUMNS.items()}

    missing_required: List[str] = []
    missing_sources: List[str] = []
    rename_map: Dict[str, str] = {}

    for req_col in spec.input_columns:
        if req_col in raw_set:
            rename_map[req_col] = req_col
            continue
        src_col = input_to_src.get(req_col)
        if src_col is None or src_col not in raw_set:
            missing_required.append(req_col)
            missing_sources.append(src_col or "<no-mapping>")
        else:
            rename_map[src_col] = req_col

    if missing_required:
        raise ExtractorMappingError(missing_required, missing_sources)

    # Also include ID columns when present
    for src_id, dst_id in CICFLOWMETER_ID_COLUMNS.items():
        if src_id in raw_set and dst_id not in rename_map.values():
            rename_map[src_id] = dst_id

    return rename_map, missing_required


def map_cicflowmeter_df(
    raw_df: pd.DataFrame,
    spec: Optional[PreprocessingSpec] = None,
    scale_seconds_to_microseconds: bool = True,
) -> pd.DataFrame:
    """
    Map a raw Python `cicflowmeter` DataFrame into exact CICIDS2017 `spec.input_columns`
    plus display ID columns (`Flow ID`, `Source IP`, `Destination IP`, `Source Port`, `Timestamp`).
    """
    active_spec = spec or PreprocessingSpec.load()
    work = raw_df.copy()
    work.columns = [(c if isinstance(c, str) else str(c)).strip() for c in work.columns]

    rename_map, _ = validate_extractor_columns(list(work.columns), active_spec)

    # Keep mapped columns + Destination Port (note dst_port maps to Destination Port)
    selected_cols = list(rename_map.keys())
    mapped = work[selected_cols].rename(columns=rename_map).copy()

    # Construct Flow ID for display/grouping only (never used by model)
    if all(c in mapped.columns for c in ("Source IP", "Destination IP", "Source Port", "Destination Port")):
        proto_col = work["protocol"] if "protocol" in work.columns else pd.Series(["0"] * len(work))
        mapped.insert(
            0,
            "Flow ID",
            [
                f"{s}-{d}-{sp}-{dp}-{pr}"
                for s, d, sp, dp, pr in zip(
                    mapped["Source IP"].tolist(),
                    mapped["Destination IP"].tolist(),
                    mapped["Source Port"].tolist(),
                    mapped["Destination Port"].tolist(),
                    proto_col.tolist(),
                )
            ],
        )

    # Unit alignment: Python cicflowmeter emits duration/IAT/active/idle in seconds; CICIDS2017 uses microseconds.
    if scale_seconds_to_microseconds:
        for col in MICROSECOND_SCALED_COLUMNS:
            if col in mapped.columns:
                vals = pd.to_numeric(mapped[col], errors="coerce").to_numpy(dtype=np.float64)
                mapped[col] = vals * 1_000_000.0

    return mapped


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Map Python cicflowmeter CSV output to CICIDS2017 spec.input_columns."
    )
    parser.add_argument("--input", type=Path, required=True, help="Raw cicflowmeter CSV path.")
    parser.add_argument("--output", type=Path, default=None, help="Output mapped CSV path.")
    parser.add_argument("--spec", type=Path, default=None, help="Path to preprocessing_spec.json.")
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Validate column mapping without writing output.",
    )
    args = parser.parse_args()

    spec = PreprocessingSpec.load(args.spec)
    df = pd.read_csv(args.input)
    try:
        mapped = map_cicflowmeter_df(df, spec=spec)
    except ExtractorMappingError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        print(
            json.dumps(
                {
                    "missing_required_columns": exc.missing_required,
                    "missing_source_columns": exc.unmapped_sources,
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        sys.exit(2)

    print(
        f"Mapped {len(mapped)} flows and all {len(spec.input_columns)} required input_columns successfully."
    )
    if args.output and not args.check_only:
        mapped.to_csv(args.output, index=False)
        print(f"Wrote mapped CSV to {args.output}")


if __name__ == "__main__":
    main()

