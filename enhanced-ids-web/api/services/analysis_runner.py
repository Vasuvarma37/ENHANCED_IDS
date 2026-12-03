"""Background CSV/PCAP upload validation, subprocess extraction, chunked ml_core inference, and reporting."""

from __future__ import annotations

import asyncio
import csv
import json
import logging
import math
import re
import shutil
import sys
import tempfile
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from fastapi import HTTPException, UploadFile, status
from sqlalchemy import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ml_core import (
    ATTRIBUTION_GRADIENT_INPUT,
    ATTRIBUTION_SHAP_GRADIENT,
    Detector,
    EmptyDataError,
    attribution_display_label,
    normalise_attribution_method,
)
from scripts.check_extractor_parity import compute_feature_drift
from scripts.feature_mapping import map_cicflowmeter_df

from ..models import AnalysisFlow, AnalysisJob
from .alert_service import advisory_text

logger = logging.getLogger(__name__)

_LABEL_CANDIDATES = ("label", "class", "attack")
_CHUNK_ROWS = 50_000
_SQL_INSERT_BATCH = 300
_UPLOAD_CHUNK_BYTES = 1024 * 1024
_EXPLAIN_CAP = 200
_SHAP_JOB_EXPLAIN_CAP = 50
_PROJECT_WEB_ROOT = Path(__file__).resolve().parent.parent.parent

_PCAP_MAGICS = (
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
)
_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


def sanitise_client_filename(filename: Optional[str]) -> str:
    """Extract safe display filename; never use for filesystem paths."""
    base = Path(filename or "upload.csv").name
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("._")
    if not cleaned:
        cleaned = "upload.csv"
    return cleaned[:120]


def _pick_column(columns: pd.Index, candidates: Tuple[str, ...]) -> Optional[str]:
    lower_map = {str(c).strip().lower(): str(c) for c in columns}
    for cand in candidates:
        if cand in lower_map:
            return lower_map[cand]
    return None


def _detect_csv_encoding(path: Path) -> str:
    """Verify UTF-8 across the whole file cleanly before chunked reading; fallback to latin-1."""
    import codecs

    decoder = codecs.getincrementaldecoder("utf-8-sig")("strict")
    with path.open("rb") as fh:
        while True:
            buf = fh.read(_UPLOAD_CHUNK_BYTES)
            if not buf:
                try:
                    decoder.decode(b"", final=True)
                    return "utf-8-sig"
                except UnicodeDecodeError:
                    return "latin-1"
            try:
                decoder.decode(buf, final=False)
            except UnicodeDecodeError:
                return "latin-1"


def _count_csv_data_rows(path: Path) -> int:
    """Fast newline count excluding header and trailing empty lines."""
    lines = 0
    last_byte = b""
    with path.open("rb") as fh:
        while True:
            buf = fh.read(_UPLOAD_CHUNK_BYTES)
            if not buf:
                break
            lines += buf.count(b"\n")
            last_byte = buf[-1:]
    if last_byte and last_byte != b"\n":
        lines += 1
    return max(0, lines - 1)


async def validate_and_stage_upload(
    file: UploadFile,
    detector: Detector,
    max_upload_bytes: int,
    allowed_extensions: Tuple[str, ...] = (".csv", ".pcap", ".pcapng"),
) -> Tuple[Path, Path, str, str, str, int]:
    """
    Validate extension (.csv/.pcap/.pcapng), stream-enforce byte limit, sanity-check
    file magic or CSV header + required columns, and stage under a UUID filename.

    Returns (temp_dir, temp_path, display_name, source_type, detected_encoding, estimated_rows).
    """
    display_name = sanitise_client_filename(file.filename)
    ext = Path(file.filename or "").suffix.lower()
    if ext not in allowed_extensions:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file extension '{ext or 'none'}'. Accepted: {', '.join(allowed_extensions)}.",
        )

    source_type = "pcap" if ext in (".pcap", ".pcapng") else "csv"
    temp_dir = Path(tempfile.mkdtemp(prefix="eids_upload_"))
    temp_path = temp_dir / f"{uuid.uuid4().hex}{ext}"

    try:
        total_bytes = 0
        with temp_path.open("wb") as out:
            while True:
                chunk = await file.read(_UPLOAD_CHUNK_BYTES)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > max_upload_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Uploaded file exceeds maximum allowed size of {max_upload_bytes // (1024 * 1024)} MB.",
                    )
                out.write(chunk)

        if total_bytes == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded file is empty.",
            )

        if source_type == "pcap":
            with temp_path.open("rb") as fh:
                magic = fh.read(4)
            if ext == ".pcap" and magic not in _PCAP_MAGICS:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid .pcap magic header.",
                )
            if ext == ".pcapng" and magic != _PCAPNG_MAGIC:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid .pcapng section header magic bytes.",
                )
            return temp_dir, temp_path, display_name, "pcap", "utf-8", 0

        # CSV validation & header sanity check
        with temp_path.open("rb") as fh:
            sample = fh.read(65_536)
        if b"\x00" in sample:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="File appears to contain binary NUL bytes and is not a valid CSV.",
            )

        encoding = await asyncio.to_thread(_detect_csv_encoding, temp_path)
        with temp_path.open("r", encoding=encoding, newline="") as fh:
            header_line = fh.readline(131_072)
            second_line = fh.readline(4096)

        if not header_line.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="CSV header row is empty.",
            )

        parsed_header = next(csv.reader([header_line]), [])
        clean_cols = [re.sub(r"^\ufeff", "", c).strip() for c in parsed_header]
        seen = set()
        dedup_cols = []
        for c in clean_cols:
            if c not in seen:
                seen.add(c)
                dedup_cols.append(c)

        if len(dedup_cols) < 2:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Header sanity check failed: expected comma-separated CICIDS2017 flow columns.",
            )

        missing = [c for c in detector.spec.input_columns if c not in seen]
        if missing:
            raise HTTPException(
                status_code=422,
                detail={
                    "detail": f"Missing {len(missing)} required columns: {', '.join(missing[:10])}"
                    + ("..." if len(missing) > 10 else ""),
                    "missing_columns": missing,
                },
            )

        if not second_line.strip():
            raise HTTPException(
                status_code=422,
                detail="CSV contains a header row but no flow data rows.",
            )

        est_rows = await asyncio.to_thread(_count_csv_data_rows, temp_path)
        return temp_dir, temp_path, display_name, "csv", encoding, est_rows
    except Exception:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise


def _parse_timestamps(series: pd.Series) -> pd.Series:
    parsed = pd.to_datetime(series, errors="coerce", format="mixed")
    if parsed.notna().sum() == 0:
        parsed = pd.to_datetime(series, errors="coerce", dayfirst=True)
    return parsed


def _choose_bucket_freq(min_ts: datetime, max_ts: datetime) -> str:
    span_sec = max(1.0, (max_ts - min_ts).total_seconds())
    if span_sec <= 600:
        return "10s"
    if span_sec <= 3600:
        return "1min"
    if span_sec <= 6 * 3600:
        return "5min"
    if span_sec <= 48 * 3600:
        return "30min"
    return "1h"


async def _extract_pcap_via_subprocess(
    pcap_path: Path,
    temp_dir: Path,
    detector: Detector,
    timeout_sec: int,
    training_stats_path: Path,
    drift_z_threshold: float,
) -> Tuple[Path, Dict[str, Any], int]:
    """Run scripts/extract_pcap.py in a timeout-bounded subprocess and map to CICIDS schema."""
    raw_csv = temp_dir / "extracted_raw.csv"
    mapped_csv = temp_dir / "extracted_mapped.csv"
    script_path = _PROJECT_WEB_ROOT / "scripts" / "extract_pcap.py"

    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        str(script_path),
        "--input",
        str(pcap_path),
        "--output",
        str(raw_csv),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise RuntimeError(f"PCAP flow extraction timed out after {timeout_sec}s.")

    if proc.returncode != 0:
        err_txt = (stderr_b or stdout_b or b"").decode("utf-8", errors="ignore").strip()
        raise RuntimeError(f"PCAP extraction failed (code {proc.returncode}): {err_txt or 'No flows extracted'}")

    raw_df = await asyncio.to_thread(pd.read_csv, raw_csv)
    if raw_df.empty:
        raise EmptyDataError()

    mapped_df = map_cicflowmeter_df(raw_df, spec=detector.spec)
    drift_report: Optional[Dict[str, Any]] = None
    if training_stats_path.is_file():
        drift_report = await asyncio.to_thread(
            compute_feature_drift, mapped_df, training_stats_path, drift_z_threshold, detector
        )

    await asyncio.to_thread(mapped_df.to_csv, mapped_csv, index=False)
    return mapped_csv, drift_report or {}, len(mapped_df)


async def run_analysis_job(
    job_id: str,
    temp_dir: Path,
    temp_path: Path,
    source_type: str,
    encoding: str,
    detector: Detector,
    session_factory: async_sessionmaker[AsyncSession],
    results_dir: Path,
    inference_semaphore: asyncio.Semaphore,
    benign_boost: float,
    pcap_timeout_sec: int = 120,
    training_stats_path: Optional[Path] = None,
    drift_z_threshold: float = 1.0,
    attribution_method: str = ATTRIBUTION_GRADIENT_INPUT,
) -> None:
    """Background task executing PCAP extraction (if PCAP) + chunked Detector.predict_df."""
    results_dir.mkdir(parents=True, exist_ok=True)
    result_csv_path = results_dir / f"{job_id}.csv"

    try:
        async with session_factory() as session:
            job = await session.get(AnalysisJob, job_id)
            if job is None:
                return
            job.status = "processing"
            await session.commit()

        feature_drift_payload: Optional[Dict[str, Any]] = None
        csv_source_path = temp_path
        csv_encoding = encoding

        if source_type == "pcap":
            stats_p = training_stats_path or (_PROJECT_WEB_ROOT / "backend_artifacts" / "training_feature_stats.csv")
            mapped_csv, drift_data, n_pcap_flows = await _extract_pcap_via_subprocess(
                temp_path, temp_dir, detector, pcap_timeout_sec, stats_p, drift_z_threshold
            )
            csv_source_path = mapped_csv
            csv_encoding = "utf-8"
            if drift_data:
                feature_drift_payload = drift_data
            async with session_factory() as session:
                job = await session.get(AnalysisJob, job_id)
                if job is not None:
                    job.progress_total = n_pcap_flows
                    await session.commit()

        total_rows = 0
        invalid_value_rows = 0
        flagged_count = 0
        explained_used = 0
        class_counts: Counter[str] = Counter()

        ip_stats: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
        has_ip_columns = False
        has_timestamp_column = False
        all_timestamps: List[pd.Series] = []
        all_flagged_flags: List[pd.Series] = []

        findings_acc: Dict[Tuple[Optional[str], Optional[str], str], Dict[str, Any]] = {}
        feat_occ: Counter[str] = Counter()
        feat_abs_sum: Dict[str, float] = defaultdict(float)
        feat_signed_sum: Dict[str, float] = defaultdict(float)

        has_labels = False
        labelled_rows = 0
        eval_true_all: List[str] = []
        eval_pred_all: List[str] = []

        reader = pd.read_csv(
            csv_source_path,
            chunksize=_CHUNK_ROWS,
            encoding=csv_encoding,
            low_memory=False,
            skipinitialspace=True,
        )

        wrote_csv_header = False
        row_offset = 0

        method_key = normalise_attribution_method(attribution_method)
        explain_cap_total = _SHAP_JOB_EXPLAIN_CAP if method_key == ATTRIBUTION_SHAP_GRADIENT else _EXPLAIN_CAP

        for raw_chunk in reader:
            if raw_chunk.empty:
                continue

            explain_remaining = max(0, explain_cap_total - explained_used)

            async with inference_semaphore:
                pred_df = await asyncio.to_thread(
                    detector.predict_df,
                    raw_chunk,
                    benign_boost,
                    None,
                    explain_remaining,
                    method_key,
                )

            chunk_len = len(pred_df)
            total_rows += chunk_len
            invalid_value_rows += int(pred_df.attrs.get("invalid_rows", 0))
            chunk_flagged = int(pred_df["flagged"].sum())
            flagged_count += chunk_flagged
            explained_used += sum(1 for tf in pred_df["top_features"] if tf is not None)

            vc = pred_df["predicted_class"].value_counts()
            for cls_name, cnt in vc.items():
                class_counts[str(cls_name)] += cnt

            flow_id_col = _pick_column(pred_df.columns, ("flow id",))
            src_ip_col = _pick_column(pred_df.columns, ("source ip", "src ip"))
            dst_ip_col = _pick_column(pred_df.columns, ("destination ip", "dst ip"))
            src_port_col = _pick_column(pred_df.columns, ("source port", "src port"))
            dst_port_col = _pick_column(pred_df.columns, ("destination port", "dst port"))
            ts_col = _pick_column(pred_df.columns, ("timestamp",))
            label_col = _pick_column(pred_df.columns, _LABEL_CANDIDATES)

            if src_ip_col or dst_ip_col:
                has_ip_columns = True

            csv_chunk = pred_df.drop(columns=["probabilities"], errors="ignore").copy()
            csv_chunk["top_features"] = [
                json.dumps(tf) if tf is not None else "" for tf in pred_df["top_features"]
            ]
            await asyncio.to_thread(
                csv_chunk.to_csv,
                result_csv_path,
                mode="w" if not wrote_csv_header else "a",
                header=not wrote_csv_header,
                index=False,
            )
            wrote_csv_header = True

            if src_ip_col:
                src_series = pred_df[src_ip_col].astype(str).str.strip()
                flg_series = pred_df["flagged"].to_numpy(dtype=bool)
                for ip_val, is_flg in zip(src_series.tolist(), flg_series.tolist()):
                    if ip_val and ip_val.lower() != "nan":
                        ip_stats[ip_val][0] += 1
                        if is_flg:
                            ip_stats[ip_val][1] += 1

            if ts_col:
                parsed_ts = _parse_timestamps(pred_df[ts_col])
                if parsed_ts.notna().any():
                    has_timestamp_column = True
                    all_timestamps.append(parsed_ts)
                    all_flagged_flags.append(pred_df["flagged"].astype(bool))

            true_labels_col: List[Optional[str]] = [None] * chunk_len
            if label_col:
                has_labels = True
                raw_lbls = pred_df[label_col].tolist()
                pred_cls_list = pred_df["predicted_class"].tolist()
                for idx_r, (rl, pc) in enumerate(zip(raw_lbls, pred_cls_list)):
                    if pd.notna(rl) and str(rl).strip() != "":
                        norm = detector.normalise_label(rl)
                        if norm and norm.lower() != "nan":
                            true_labels_col[idx_r] = norm
                            eval_true_all.append(norm)
                            eval_pred_all.append(str(pc))
                            labelled_rows += 1

            src_ips = pred_df[src_ip_col].tolist() if src_ip_col else [None] * chunk_len
            dst_ips = pred_df[dst_ip_col].tolist() if dst_ip_col else [None] * chunk_len
            flow_ids = pred_df[flow_id_col].tolist() if flow_id_col else [None] * chunk_len
            src_ports = pred_df[src_port_col].tolist() if src_port_col else [None] * chunk_len
            dst_ports = pred_df[dst_port_col].tolist() if dst_port_col else [None] * chunk_len
            timestamps = pred_df[ts_col].tolist() if ts_col else [None] * chunk_len
            pred_classes = pred_df["predicted_class"].tolist()
            atk_scores = pred_df["attack_score"].tolist()
            confidences = pred_df["confidence"].tolist()
            flagged_list = pred_df["flagged"].tolist()
            had_invalids = pred_df["had_invalid_values"].tolist()
            top_features_col = pred_df["top_features"].tolist()

            def _clean_str(v: Any) -> Optional[str]:
                if v is None or pd.isna(v):
                    return None
                s = str(v).strip()
                return s if s and s.lower() != "nan" else None

            def _clean_port(v: Any) -> Optional[int]:
                if v is None or pd.isna(v):
                    return None
                try:
                    return int(float(v))
                except (ValueError, TypeError):
                    return None

            flow_rows_payload: List[Dict[str, Any]] = []
            for idx_r in range(chunk_len):
                src_ip = _clean_str(src_ips[idx_r])
                dst_ip = _clean_str(dst_ips[idx_r])
                flow_id = _clean_str(flow_ids[idx_r])
                src_port = _clean_port(src_ports[idx_r])
                dst_port = _clean_port(dst_ports[idx_r])
                ts_val = _clean_str(timestamps[idx_r])

                pred_cls = str(pred_classes[idx_r])
                atk_score = float(atk_scores[idx_r])
                conf = float(confidences[idx_r])
                is_flg = bool(flagged_list[idx_r])
                had_inv = bool(had_invalids[idx_r])
                tf_list = top_features_col[idx_r]

                if is_flg:
                    key = (src_ip, dst_ip, pred_cls) if (src_ip or dst_ip) else (None, None, pred_cls)
                    rec = findings_acc.get(key)
                    if rec is None:
                        findings_acc[key] = {
                            "source_ip": key[0],
                            "destination_ip": key[1],
                            "predicted_class": pred_cls,
                            "flow_count": 1,
                            "max_attack_score": atk_score,
                            "sum_attack_score": atk_score,
                            "first_seen": ts_val,
                            "last_seen": ts_val,
                        }
                    else:
                        rec["flow_count"] += 1
                        rec["max_attack_score"] = max(rec["max_attack_score"], atk_score)
                        rec["sum_attack_score"] += atk_score
                        if ts_val:
                            if rec["first_seen"] is None or ts_val < rec["first_seen"]:
                                rec["first_seen"] = ts_val
                            if rec["last_seen"] is None or ts_val > rec["last_seen"]:
                                rec["last_seen"] = ts_val

                    if tf_list:
                        for item in tf_list:
                            fname = str(item["feature"])
                            attr = float(item["attribution"])
                            feat_occ[fname] += 1
                            feat_abs_sum[fname] += abs(attr)
                            feat_signed_sum[fname] += attr

                flow_rows_payload.append(
                    {
                        "analysis_id": job_id,
                        "row_index": row_offset + idx_r,
                        "flow_id": flow_id,
                        "source_ip": src_ip,
                        "destination_ip": dst_ip,
                        "source_port": src_port,
                        "destination_port": dst_port,
                        "timestamp": ts_val,
                        "predicted_class": pred_cls,
                        "attack_score": atk_score,
                        "confidence": conf,
                        "flagged": is_flg,
                        "true_label": true_labels_col[idx_r],
                        "had_invalid_values": had_inv,
                        "top_features_json": json.dumps(tf_list) if tf_list is not None else None,
                    }
                )

            row_offset += chunk_len

            async with session_factory() as session:
                for b_start in range(0, len(flow_rows_payload), _SQL_INSERT_BATCH):
                    await session.execute(
                        insert(AnalysisFlow),
                        flow_rows_payload[b_start : b_start + _SQL_INSERT_BATCH],
                    )
                job = await session.get(AnalysisJob, job_id)
                if job is not None:
                    job.progress_processed = total_rows
                    if job.progress_total < total_rows:
                        job.progress_total = total_rows
                await session.commit()

        if total_rows == 0:
            raise EmptyDataError()

        timeline_payload: Optional[List[Dict[str, Any]]] = None
        if has_timestamp_column and all_timestamps:
            ts_cat = pd.concat(all_timestamps, ignore_index=True)
            flg_cat = pd.concat(all_flagged_flags, ignore_index=True)
            valid_mask = ts_cat.notna()
            if valid_mask.any():
                ts_valid = ts_cat[valid_mask]
                flg_valid = flg_cat[valid_mask].astype(int)
                freq = _choose_bucket_freq(ts_valid.min().to_pydatetime(), ts_valid.max().to_pydatetime())
                df_tl = pd.DataFrame({"ts": ts_valid, "flagged": flg_valid})
                df_tl["bucket"] = df_tl["ts"].dt.floor(freq)
                grouped_tl = df_tl.groupby("bucket", sort=True).agg(
                    total=("flagged", "count"),
                    flagged=("flagged", "sum"),
                )
                timeline_payload = [
                    {
                        "bucket": pd.Timestamp(str(idx)).isoformat(),
                        "total": int(row["total"]),
                        "flagged": int(row["flagged"]),
                    }
                    for idx, row in grouped_tl.iterrows()
                ]

        top_ips_payload: Optional[List[Dict[str, Any]]] = None
        if has_ip_columns and ip_stats:
            ranked_ips = sorted(ip_stats.items(), key=lambda kv: (kv[1][1], kv[1][0]), reverse=True)[:10]
            top_ips_payload = [
                {"source_ip": ip, "total_count": counts[0], "flagged_count": counts[1]}
                for ip, counts in ranked_ips
                if counts[1] > 0 or len(ranked_ips) <= 10
            ]

        top_contrib_payload = []
        for fname, occ in feat_occ.most_common(10):
            top_contrib_payload.append(
                {
                    "feature": fname,
                    "flagged_occurrences": occ,
                    "mean_abs_attribution": float(feat_abs_sum[fname] / occ),
                    "mean_attribution": float(feat_signed_sum[fname] / occ),
                }
            )

        findings_list: List[Dict[str, Any]] = []
        for rec in findings_acc.values():
            cnt = rec["flow_count"]
            findings_list.append(
                {
                    "source_ip": rec["source_ip"],
                    "destination_ip": rec["destination_ip"],
                    "predicted_class": rec["predicted_class"],
                    "flow_count": cnt,
                    "max_attack_score": float(rec["max_attack_score"]),
                    "mean_attack_score": float(rec["sum_attack_score"] / cnt),
                    "first_seen": rec["first_seen"],
                    "last_seen": rec["last_seen"],
                    "advisory_action": advisory_text(
                        rec["predicted_class"], rec["source_ip"], rec["destination_ip"]
                    ),
                }
            )
        findings_list.sort(
            key=lambda x: (x["flow_count"] * math.log1p(x["max_attack_score"] + 1.0), x["max_attack_score"]),
            reverse=True,
        )
        findings_list = findings_list[:500]

        summary_payload = {
            "total_rows": total_rows,
            "invalid_value_rows": invalid_value_rows,
            "flagged_count": flagged_count,
            "flagged_pct": round((flagged_count / total_rows) * 100.0, 4) if total_rows else 0.0,
            "class_counts": dict(class_counts),
            "has_ip_columns": has_ip_columns,
            "has_timestamp_column": has_timestamp_column,
            "top_source_ips": top_ips_payload,
            "timeline": timeline_payload,
            "top_contributing_features": top_contrib_payload,
            "feature_drift": feature_drift_payload,
            "attribution_method": attribution_display_label(method_key),
        }

        evaluation_payload: Optional[Dict[str, Any]] = None
        if has_labels and labelled_rows > 0:
            known_classes = list(detector.spec.classes)
            known_set = set(known_classes)
            unmapped = sorted({lbl for lbl in eval_true_all if lbl not in known_set})
            axis_labels = known_classes + unmapped
            lbl_to_idx = {lbl: idx for idx, lbl in enumerate(axis_labels)}
            k = len(axis_labels)
            cm = np.zeros((k, k), dtype=np.int64)
            correct = 0
            benign_cls = detector.spec.benign_class
            actual_benign = 0
            benign_fp = 0

            for yt, yp in zip(eval_true_all, eval_pred_all):
                if yt == yp:
                    correct += 1
                cm[lbl_to_idx[yt], lbl_to_idx[yp]] += 1
                if yt == benign_cls:
                    actual_benign += 1
                    if yp != benign_cls:
                        benign_fp += 1

            per_class_recall: Dict[str, float] = {}
            per_class_support: Dict[str, int] = {}
            for idx_c, cls_name in enumerate(axis_labels):
                sup = int(cm[idx_c, :].sum())
                if sup > 0:
                    per_class_support[cls_name] = sup
                    per_class_recall[cls_name] = float(cm[idx_c, idx_c] / sup)

            far = float(benign_fp / actual_benign) if actual_benign > 0 else None
            evaluation_payload = {
                "labelled_rows": labelled_rows,
                "accuracy": float(correct / labelled_rows),
                "false_alarm_rate": far,
                "per_class_recall": per_class_recall,
                "per_class_support": per_class_support,
                "confusion_matrix": {
                    "labels": axis_labels,
                    "matrix": cm.tolist(),
                },
                "unmapped_labels": unmapped,
            }

        async with session_factory() as session:
            job = await session.get(AnalysisJob, job_id)
            if job is not None:
                job.status = "completed"
                job.progress_processed = total_rows
                job.progress_total = total_rows
                job.total_rows = total_rows
                job.invalid_value_rows = invalid_value_rows
                job.flagged_count = flagged_count
                job.summary_json = json.dumps(summary_payload)
                job.evaluation_json = json.dumps(evaluation_payload) if evaluation_payload else None
                job.findings_json = json.dumps(findings_list)
                job.results_csv_path = str(result_csv_path)
                job.completed_at = datetime.now(timezone.utc)
                await session.commit()

    except Exception as exc:
        logger.exception("Analysis job %s failed", job_id)
        if result_csv_path.exists():
            result_csv_path.unlink(missing_ok=True)
        async with session_factory() as session:
            job = await session.get(AnalysisJob, job_id)
            if job is not None:
                job.status = "failed"
                job.error_message = str(exc)
                job.completed_at = datetime.now(timezone.utc)
                await session.commit()
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
