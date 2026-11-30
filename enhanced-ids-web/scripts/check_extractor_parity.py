"""
Extractor feature-drift parity check against backend_artifacts/training_feature_stats.csv.

Runs Python cicflowmeter extraction + feature_mapping on a sample PCAP/PCAPNG,
normalises through ml_core.Detector._preprocess() (zero duplicated preprocessing),
compares per-feature normalised mean/std/min/max against training_feature_stats.csv,
prints large-drift features, and exposes `compute_feature_drift()` for PCAP & Live UI.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from ml_core.detector import Detector, normalise_headers
from ml_core.spec import PreprocessingSpec
from scripts.extract_pcap import extract_pcap_to_csv
from scripts.feature_mapping import map_cicflowmeter_df

_DEFAULT_STATS = _ROOT / "backend_artifacts" / "training_feature_stats.csv"
_DEFAULT_REPORT = _ROOT / "ml_core" / "extractor_drift_report.json"


def compute_feature_drift(
    mapped_df: pd.DataFrame,
    stats_path: Path = _DEFAULT_STATS,
    z_threshold: float = 1.0,
    detector: Optional[Detector] = None,
) -> Dict[str, Any]:
    """
    Compare normalised selected features from `mapped_df` against
    `backend_artifacts/training_feature_stats.csv` (feature, mean, std, min, max).
    """
    stats_df = pd.read_csv(stats_path)
    # Handle unnamed index column exported by pandas to_csv()
    feat_col = stats_df.columns[0]
    stats_df = stats_df.rename(columns={feat_col: "feature"})

    if mapped_df.empty:
        return {
            "high_drift": False,
            "sample_flows": 0,
            "z_threshold": z_threshold,
            "mean_selected_z": 0.0,
            "drifting_selected_count": 0,
            "total_selected_count": len(stats_df),
            "top_drifting_features": [],
            "message": "No flows evaluated for feature drift.",
        }

    det = detector
    if det is None:
        spec = PreprocessingSpec.load()
        det = Detector(Path(_ROOT / "backend_artifacts" / spec.model_file), spec, eager_load=False)

    clean_df = normalise_headers(mapped_df, det.spec.duplicate_column_suffix_dropped)
    _, X_selected, _ = det._preprocess(clean_df)  # (N, 31) in canonical normalised training space
    sel_names = det.spec.selected_feature_names
    name_to_idx = {name: i for i, name in enumerate(sel_names)}

    comparisons: List[Dict[str, Any]] = []
    z_vals: List[float] = []
    drifting_count = 0

    for _, row in stats_df.iterrows():
        feat = str(row["feature"])
        if feat not in name_to_idx:
            continue
        col_vals = X_selected[:, name_to_idx[feat]].astype(np.float64)
        sample_mean = float(np.mean(col_vals))
        sample_std = float(np.std(col_vals, ddof=0))
        train_mean = float(row["mean"])
        train_std = float(row["std"])
        train_min = float(row["min"])
        train_max = float(row["max"])

        z_shift = abs(sample_mean - train_mean) / max(train_std, 1e-6)
        std_ratio = sample_std / max(train_std, 1e-6)
        out_of_range = float(np.mean((col_vals < train_min) | (col_vals > train_max)))

        z_vals.append(z_shift)
        if z_shift > z_threshold:
            drifting_count += 1

        comparisons.append(
            {
                "feature": feat,
                "sample_mean": round(sample_mean, 5),
                "train_mean": round(train_mean, 5),
                "sample_std": round(sample_std, 5),
                "train_std": round(train_std, 5),
                "z_shift": round(float(z_shift), 4),
                "std_ratio": round(float(std_ratio), 4),
                "out_of_range_frac": round(out_of_range, 4),
            }
        )

    comparisons.sort(key=lambda x: x["z_shift"], reverse=True)
    mean_z = float(np.mean(z_vals)) if z_vals else 0.0
    total_sel = len(stats_df)
    high_drift = (mean_z > z_threshold) or (drifting_count >= 3)

    msg = (
        f"High feature drift detected: {drifting_count}/{total_sel} selected features exceed "
        f"|z|>{z_threshold:.1f} (mean |z|={mean_z:.2f}). Traffic or extractor semantics differ from CICIDS2017."
        if high_drift
        else f"Feature drift within threshold ({drifting_count}/{total_sel} selected features exceed |z|>{z_threshold:.1f}, mean |z|={mean_z:.2f})."
    )

    return {
        "high_drift": high_drift,
        "sample_flows": len(mapped_df),
        "z_threshold": float(z_threshold),
        "mean_selected_z": round(mean_z, 4),
        "drifting_selected_count": drifting_count,
        "total_selected_count": total_sel,
        "top_drifting_features": comparisons[:15],
        "message": msg,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run cicflowmeter on a sample PCAP and measure normalised feature drift vs backend_artifacts/training_feature_stats.csv."
    )
    parser.add_argument(
        "--pcap",
        type=Path,
        required=True,
        help="Path to sample .pcap / .pcapng file.",
    )
    parser.add_argument("--stats", type=Path, default=_DEFAULT_STATS)
    parser.add_argument("--report", type=Path, default=_DEFAULT_REPORT)
    parser.add_argument("--z-threshold", type=float, default=1.0)
    args = parser.parse_args()

    spec = PreprocessingSpec.load()
    det = Detector(_ROOT / "backend_artifacts" / spec.model_file, spec, eager_load=False)
    with tempfile.TemporaryDirectory(prefix="eids_drift_") as td:
        raw_csv = Path(td) / "raw_flows.csv"
        n_flows = extract_pcap_to_csv(args.pcap, raw_csv)
        if n_flows == 0:
            raise RuntimeError(f"No flows extracted from {args.pcap}")
        raw_df = pd.read_csv(raw_csv)
        mapped_df = map_cicflowmeter_df(raw_df, spec=spec)

    report = compute_feature_drift(
        mapped_df, stats_path=args.stats, z_threshold=args.z_threshold, detector=det
    )
    report["pcap_path"] = str(args.pcap)
    args.report.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"Sample PCAP: {args.pcap} | Flows extracted: {report['sample_flows']}")
    print(report["message"])
    print("-" * 100)
    print(
        f"{'Feature':<28} {'Norm Mean':>12} {'Train Mean':>12} {'Norm Std':>11} {'Train Std':>11} {'|z|':>9} {'OOR %':>8}"
    )
    print("-" * 100)
    for item in report["top_drifting_features"]:
        print(
            f"{item['feature']:<28} "
            f"{item['sample_mean']:>12.4f} {item['train_mean']:>12.4f} "
            f"{item['sample_std']:>11.4f} {item['train_std']:>11.4f} "
            f"{item['z_shift']:>9.3f} {item['out_of_range_frac']*100:>7.1f}%"
        )
    print("-" * 100)
    print(f"Saved JSON report to {args.report}")


if __name__ == "__main__":
    main()
