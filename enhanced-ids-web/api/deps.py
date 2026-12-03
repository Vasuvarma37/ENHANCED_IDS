"""FastAPI dependency helpers retrieving app-state services."""

from __future__ import annotations

from typing import AsyncGenerator

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from ml_core import Detector

from .config import Settings
from .models import AppSetting, DEFAULT_SEVERITY_RULES


async def get_db(request: Request) -> AsyncGenerator[AsyncSession, None]:
    session_factory = request.app.state.session_factory
    async with session_factory() as session:
        yield session


def get_detector(request: Request) -> Detector:
    return request.app.state.detector


def get_app_settings(request: Request) -> Settings:
    return request.app.state.settings


async def get_or_create_settings_row(db: AsyncSession) -> AppSetting:
    import json

    row = await db.get(AppSetting, 1)
    if row is None:
        row = AppSetting(
            id=1,
            benign_boost=1.0,
            alert_retention_days=30,
            drift_z_threshold=1.0,
            attribution_method="gradient_x_input",
            severity_rules_json=json.dumps(DEFAULT_SEVERITY_RULES),
        )
        db.add(row)
        await db.commit()
        await db.refresh(row)
    return row
