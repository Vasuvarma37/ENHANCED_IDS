"""Settings endpoints (admin-only mutation for benign_boost, drift threshold, retention, severity rules)."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from ml_core import Detector, normalise_attribution_method

from ..auth import get_current_user, require_admin
from ..deps import get_db, get_detector, get_or_create_settings_row
from ..models import AppSetting
from ..schemas import SettingsResponse, SettingsUpdateRequest, SeverityRules, UserInfo
from ..services.alert_service import load_severity_rules

router = APIRouter(prefix="/api/settings", tags=["settings"])


def _to_settings_response(row: AppSetting, request: Request, detector: Detector) -> SettingsResponse:
    rules_dict = load_severity_rules(row)
    method_key = normalise_attribution_method(getattr(row, "attribution_method", None))
    if method_key not in ("gradient_x_input", "shap_gradient"):
        method_key = "gradient_x_input"
    return SettingsResponse(
        benign_boost=row.benign_boost,
        alert_retention_days=row.alert_retention_days,
        drift_z_threshold=row.drift_z_threshold,
        severity_rules=SeverityRules(**rules_dict),
        max_upload_mb=request.app.state.settings.max_upload_mb,
        classes=detector.spec.classes,
        selected_feature_count=len(detector.spec.selected_feature_names),
        attribution_method=method_key,  # type: ignore[arg-type]
    )


@router.get("", response_model=SettingsResponse)
async def read_settings(
    request: Request,
    _user: UserInfo = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    detector: Detector = Depends(get_detector),
) -> SettingsResponse:
    row = await get_or_create_settings_row(db)
    return _to_settings_response(row, request, detector)


@router.patch("", response_model=SettingsResponse)
async def update_settings(
    body: SettingsUpdateRequest,
    request: Request,
    _admin: UserInfo = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
    detector: Detector = Depends(get_detector),
) -> SettingsResponse:
    row = await get_or_create_settings_row(db)
    if body.benign_boost is not None:
        row.benign_boost = float(body.benign_boost)
    if body.alert_retention_days is not None:
        row.alert_retention_days = body.alert_retention_days
    if body.drift_z_threshold is not None:
        row.drift_z_threshold = float(body.drift_z_threshold)
    if body.attribution_method is not None:
        row.attribution_method = body.attribution_method
    if body.severity_rules is not None:
        row.severity_rules_json = json.dumps(body.severity_rules.model_dump())
    await db.commit()
    await db.refresh(row)
    return _to_settings_response(row, request, detector)
