"""Analysis endpoints: CSV upload, job progress/summary, flow filtering, CSV export."""

from __future__ import annotations

import asyncio
import json
import math
import uuid
from pathlib import Path
from typing import List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import FileResponse
from sqlalchemy import desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ml_core import Detector, attribution_display_label, read_csv_auto

from ..auth import get_current_user
from ..deps import get_db, get_detector, get_or_create_settings_row
from ..models import AnalysisFlow, AnalysisJob
from ..rate_limit import client_key
from ..schemas import (
    AnalysisCreatedResponse,
    AnalysisDetailResponse,
    AnalysisFinding,
    AnalysisListItem,
    AnalysisSummary,
    EvaluationMetrics,
    FeatureContribution,
    FlowRecord,
    FlowShapResponse,
    FlowsPageResponse,
    MissingColumnsDetail,
    UserInfo,
)
from ..services.analysis_runner import run_analysis_job, validate_and_stage_upload

router = APIRouter(prefix="/api/analyses", tags=["analyses"])


def _validate_job_id(job_id: str) -> str:
    try:
        return str(uuid.UUID(job_id))
    except ValueError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis not found")


@router.post(
    "",
    response_model=AnalysisCreatedResponse,
    status_code=status.HTTP_202_ACCEPTED,
    responses={422: {"model": MissingColumnsDetail}},
)
async def create_analysis(
    request: Request,
    file: UploadFile = File(...),
    user: UserInfo = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    detector: Detector = Depends(get_detector),
) -> AnalysisCreatedResponse:
    request.app.state.upload_limiter.check(client_key(request, "upload"))
    settings = request.app.state.settings

    # Fast header size guard when Content-Length is supplied
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > settings.max_upload_bytes + 2 * 1024 * 1024:
                raise HTTPException(
                    status_code=413,
                    detail=f"Request exceeds maximum upload limit ({settings.max_upload_mb} MB).",
                )
        except ValueError:
            pass

    temp_dir, temp_path, safe_name, source_type, encoding, est_rows = await validate_and_stage_upload(
        file=file,
        detector=detector,
        max_upload_bytes=settings.max_upload_bytes,
        allowed_extensions=(".csv", ".pcap", ".pcapng"),
    )

    job_id = str(uuid.uuid4())
    try:
        cfg_row = await get_or_create_settings_row(db)
        benign_boost = float(cfg_row.benign_boost)
        drift_z_threshold = float(cfg_row.drift_z_threshold)
        attribution_method = getattr(cfg_row, "attribution_method", "gradient_x_input")

        job = AnalysisJob(
            id=job_id,
            original_filename=safe_name,
            source_type=source_type,
            status="queued",
            progress_processed=0,
            progress_total=est_rows,
            attribution_method=attribution_method,
            created_by=user.username,
        )
        db.add(job)
        await db.commit()
    except Exception:
        import shutil

        shutil.rmtree(temp_dir, ignore_errors=True)
        raise

    results_dir = Path(settings.data_dir) / "results"
    task = asyncio.create_task(
        run_analysis_job(
            job_id=job_id,
            temp_dir=temp_dir,
            temp_path=temp_path,
            source_type=source_type,
            encoding=encoding,
            detector=detector,
            session_factory=request.app.state.session_factory,
            results_dir=results_dir,
            inference_semaphore=request.app.state.inference_semaphore,
            benign_boost=benign_boost,
            pcap_timeout_sec=settings.pcap_extract_timeout_sec,
            training_stats_path=Path(settings.training_stats_path),
            drift_z_threshold=drift_z_threshold,
            attribution_method=attribution_method,
        )
    )
    request.app.state.background_tasks.add(task)
    task.add_done_callback(request.app.state.background_tasks.discard)

    return AnalysisCreatedResponse(job_id=job_id, status="queued")


@router.get("", response_model=List[AnalysisListItem])
async def list_analyses(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _user: UserInfo = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> List[AnalysisListItem]:
    rows = (
        await db.execute(
            select(AnalysisJob).order_by(desc(AnalysisJob.created_at)).offset(offset).limit(limit)
        )
    ).scalars().all()
    return [
        AnalysisListItem(
            id=r.id,
            original_filename=r.original_filename,
            source_type=r.source_type,
            status=r.status,
            progress_processed=r.progress_processed,
            progress_total=r.progress_total,
            total_rows=r.total_rows,
            flagged_count=r.flagged_count,
            invalid_value_rows=r.invalid_value_rows,
            created_by=r.created_by,
            created_at=r.created_at,
            completed_at=r.completed_at,
        )
        for r in rows
    ]


@router.get("/{job_id}", response_model=AnalysisDetailResponse)
async def get_analysis(
    job_id: str,
    _user: UserInfo = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> AnalysisDetailResponse:
    safe_id = _validate_job_id(job_id)
    job = await db.get(AnalysisJob, safe_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis not found")

    summary = AnalysisSummary(**json.loads(job.summary_json)) if job.summary_json else None
    evaluation = EvaluationMetrics(**json.loads(job.evaluation_json)) if job.evaluation_json else None
    findings = [AnalysisFinding(**item) for item in json.loads(job.findings_json)] if job.findings_json else []

    return AnalysisDetailResponse(
        id=job.id,
        original_filename=job.original_filename,
        source_type=job.source_type,
        status=job.status,
        progress_processed=job.progress_processed,
        progress_total=job.progress_total,
        error_message=job.error_message,
        created_by=job.created_by,
        created_at=job.created_at,
        completed_at=job.completed_at,
        summary=summary,
        findings=findings,
        evaluation=evaluation,
        attribution_method=attribution_display_label(getattr(job, "attribution_method", None)),
    )


@router.get("/{job_id}/flows", response_model=FlowsPageResponse)
async def get_analysis_flows(
    job_id: str,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    predicted_class: Optional[str] = Query(default=None),
    flagged_only: bool = Query(default=False),
    min_score: Optional[float] = Query(default=None, ge=0.0, le=1.0),
    max_score: Optional[float] = Query(default=None, ge=0.0, le=1.0),
    search: Optional[str] = Query(default=None, max_length=128),
    _user: UserInfo = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> FlowsPageResponse:
    safe_id = _validate_job_id(job_id)
    job = await db.get(AnalysisJob, safe_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis not found")

    conditions = [AnalysisFlow.analysis_id == safe_id]
    if predicted_class:
        conditions.append(AnalysisFlow.predicted_class == predicted_class)
    if flagged_only:
        conditions.append(AnalysisFlow.flagged.is_(True))
    if min_score is not None:
        conditions.append(AnalysisFlow.attack_score >= min_score)
    if max_score is not None:
        conditions.append(AnalysisFlow.attack_score <= max_score)
    if search:
        term = f"%{search.strip()}%"
        conditions.append(
            or_(
                AnalysisFlow.source_ip.ilike(term),
                AnalysisFlow.destination_ip.ilike(term),
                AnalysisFlow.flow_id.ilike(term),
                AnalysisFlow.predicted_class.ilike(term),
            )
        )

    total = (
        await db.execute(select(func.count(AnalysisFlow.id)).where(*conditions))
    ).scalar_one()
    total_pages = max(1, math.ceil(total / page_size)) if total else 1
    offset = (page - 1) * page_size

    rows = (
        await db.execute(
            select(AnalysisFlow)
            .where(*conditions)
            .order_by(desc(AnalysisFlow.flagged), desc(AnalysisFlow.attack_score), AnalysisFlow.row_index)
            .offset(offset)
            .limit(page_size)
        )
    ).scalars().all()

    items: List[FlowRecord] = []
    for r in rows:
        tf = (
            [FeatureContribution(**f) for f in json.loads(r.top_features_json)]
            if r.top_features_json
            else None
        )
        items.append(
            FlowRecord(
                id=r.id,
                row_index=r.row_index,
                flow_id=r.flow_id,
                source_ip=r.source_ip,
                destination_ip=r.destination_ip,
                source_port=r.source_port,
                destination_port=r.destination_port,
                timestamp=r.timestamp,
                predicted_class=r.predicted_class,
                attack_score=r.attack_score,
                confidence=r.confidence,
                flagged=r.flagged,
                true_label=r.true_label,
                had_invalid_values=r.had_invalid_values,
                top_features=tf,
            )
        )

    return FlowsPageResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
        attribution_method=attribution_display_label(getattr(job, "attribution_method", None)),
    )


@router.post("/{job_id}/flows/{flow_id}/shap", response_model=FlowShapResponse)
async def explain_analysis_flow_shap(
    job_id: str,
    flow_id: int,
    request: Request,
    _user: UserInfo = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    detector: Detector = Depends(get_detector),
) -> FlowShapResponse:
    """Compute on-demand KernelSHAP feature breakdown for any single flow in a completed job."""
    safe_id = _validate_job_id(job_id)
    job = await db.get(AnalysisJob, safe_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis not found")
    if job.status != "completed" or not job.results_csv_path:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Flow results are not ready (status: {job.status})",
        )

    flow = await db.get(AnalysisFlow, flow_id)
    if flow is None or flow.analysis_id != safe_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Flow not found")

    csv_path = Path(job.results_csv_path)
    if not csv_path.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Result file missing")

    skip_rows = range(1, flow.row_index + 1) if flow.row_index > 0 else None
    row_df = await asyncio.to_thread(read_csv_auto, csv_path, skiprows=skip_rows, nrows=1)
    if row_df.empty:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Flow row not found in CSV")

    cfg_row = await get_or_create_settings_row(db)
    async with request.app.state.inference_semaphore:
        shap_payload = await asyncio.to_thread(
            detector.explain_flow_shap,
            row_df,
            float(cfg_row.benign_boost),
        )

    return FlowShapResponse(**shap_payload)


@router.get("/{job_id}/download")
async def download_analysis_csv(
    job_id: str,
    _user: UserInfo = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> FileResponse:
    safe_id = _validate_job_id(job_id)
    job = await db.get(AnalysisJob, safe_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis not found")
    if job.status != "completed" or not job.results_csv_path:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Results CSV is not ready (status: {job.status})",
        )
    csv_path = Path(job.results_csv_path)
    if not csv_path.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Result file missing")

    return FileResponse(
        path=str(csv_path),
        media_type="text/csv",
        filename=f"analysis_{safe_id}_results.csv",
    )
