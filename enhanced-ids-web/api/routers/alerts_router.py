"""Persisted alerts endpoints: filtering, workflow updates, statistics, and retention pruning."""

from __future__ import annotations

import json
import math
from collections import Counter
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth import get_current_user, require_admin
from ..deps import get_db, get_or_create_settings_row
from ..models import Alert
from ..schemas import (
    AlertRecord,
    AlertStatsResponse,
    AlertsPageResponse,
    AlertUpdateRequest,
    FeatureContribution,
    PruneResponse,
    UserInfo,
)
from ..services.alert_service import prune_expired_alerts

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


def _to_alert_record(row: Alert) -> AlertRecord:
    tf = (
        [FeatureContribution(**f) for f in json.loads(row.top_features_json)]
        if row.top_features_json
        else None
    )
    return AlertRecord(
        id=row.id,
        bucket_start=row.bucket_start,
        source_ip=row.source_ip,
        destination_ip=row.destination_ip,
        predicted_class=row.predicted_class,
        severity=row.severity,  # type: ignore[arg-type]
        status=row.status,  # type: ignore[arg-type]
        flow_count=row.flow_count,
        max_attack_score=row.max_attack_score,
        mean_attack_score=row.mean_attack_score,
        sample_flow_id=row.sample_flow_id,
        top_features=tf,
        advisory_action=row.advisory_action,
        analyst_notes=row.analyst_notes,
        first_seen=row.first_seen,
        last_seen=row.last_seen,
        updated_at=row.updated_at,
    )


@router.get("/stats", response_model=AlertStatsResponse)
async def get_alert_stats(
    _user: UserInfo = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> AlertStatsResponse:
    rows = (await db.execute(select(Alert))).scalars().all()
    by_status: Counter[str] = Counter()
    by_severity: Counter[str] = Counter()
    by_class: Counter[str] = Counter()
    by_bucket: Counter[str] = Counter()

    for r in rows:
        by_status[r.status] += 1
        by_severity[r.severity] += 1
        by_class[r.predicted_class] += 1
        by_bucket[r.bucket_start.isoformat()] += r.flow_count

    trend = [{"bucket": k, "flagged_flows": v} for k, v in sorted(by_bucket.items())[-24:]]
    return AlertStatsResponse(
        total=len(rows),
        by_status=dict(by_status),
        by_severity=dict(by_severity),
        by_class=dict(by_class),
        bucket_trend=trend,
    )


@router.get("", response_model=AlertsPageResponse)
async def list_alerts(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    alert_status: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[str] = Query(default=None),
    predicted_class: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=128),
    _user: UserInfo = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> AlertsPageResponse:
    conditions = []
    if alert_status:
        conditions.append(Alert.status == alert_status)
    if severity:
        conditions.append(Alert.severity == severity)
    if predicted_class:
        conditions.append(Alert.predicted_class == predicted_class)
    if search:
        term = f"%{search.strip()}%"
        conditions.append(
            or_(
                Alert.source_ip.ilike(term),
                Alert.destination_ip.ilike(term),
                Alert.predicted_class.ilike(term),
                Alert.analyst_notes.ilike(term),
            )
        )

    total = (await db.execute(select(func.count(Alert.id)).where(*conditions))).scalar_one()
    total_pages = max(1, math.ceil(total / page_size)) if total else 1
    offset = (page - 1) * page_size

    rows = (
        await db.execute(
            select(Alert)
            .where(*conditions)
            .order_by(desc(Alert.last_seen), desc(Alert.max_attack_score))
            .offset(offset)
            .limit(page_size)
        )
    ).scalars().all()

    return AlertsPageResponse(
        items=[_to_alert_record(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.patch("/{alert_id}", response_model=AlertRecord)
async def update_alert(
    alert_id: str,
    body: AlertUpdateRequest,
    _user: UserInfo = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> AlertRecord:
    row = await db.get(Alert, alert_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    if body.status is not None:
        row.status = body.status
    if body.analyst_notes is not None:
        row.analyst_notes = body.analyst_notes
    await db.commit()
    await db.refresh(row)
    return _to_alert_record(row)


@router.post("/prune", response_model=PruneResponse)
async def prune_alerts(
    _admin: UserInfo = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> PruneResponse:
    cfg = await get_or_create_settings_row(db)
    deleted = await prune_expired_alerts(db, cfg.alert_retention_days)
    return PruneResponse(deleted_count=deleted, retention_days=cfg.alert_retention_days)

