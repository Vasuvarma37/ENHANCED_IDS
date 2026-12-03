"""FastAPI application entrypoint and lifespan manager for Enhanced IDS (Phase 1 + Phase 2)."""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from ml_core import Detector, MissingColumnsError, PreprocessingSpec

from .auth import seed_default_users
from .config import Settings, get_settings
from .database import Base, build_engine, build_session_factory, ensure_schema_migrations
from .deps import get_or_create_settings_row
from .logging_config import configure_logging, request_id_ctx
from .rate_limit import SlidingWindowRateLimiter
from .routers import (
    alerts_router,
    analyses_router,
    auth_router,
    health_router,
    live_router,
    settings_router,
)
from .services.alert_service import prune_expired_alerts
from .services.live_manager import LiveCaptureManager

logger = logging.getLogger(__name__)


def create_app(
    custom_settings: Optional[Settings] = None,
    shared_detector: Optional[Detector] = None,
) -> FastAPI:
    cfg = custom_settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        configure_logging()
        cfg.validate_production_secrets()

        Path(cfg.data_dir).mkdir(parents=True, exist_ok=True)
        (Path(cfg.data_dir) / "results").mkdir(parents=True, exist_ok=True)

        engine = build_engine(cfg.database_url)
        session_factory = build_session_factory(engine)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        await ensure_schema_migrations(engine)

        async with session_factory() as session:
            await seed_default_users(session, cfg)
            cfg_row = await get_or_create_settings_row(session)
            await prune_expired_alerts(session, cfg_row.alert_retention_days)

        if shared_detector is not None:
            detector = shared_detector
        else:
            spec = PreprocessingSpec.load(Path(cfg.spec_path))
            detector = Detector(Path(cfg.model_path), spec, eager_load=True)

        inference_semaphore = asyncio.Semaphore(2)
        live_manager = LiveCaptureManager(
            detector=detector,
            session_factory=session_factory,
            inference_semaphore=inference_semaphore,
            training_stats_path=Path(cfg.training_stats_path),
        )

        app.state.settings = cfg
        app.state.engine = engine
        app.state.session_factory = session_factory
        app.state.detector = detector
        app.state.background_tasks = set()
        app.state.inference_semaphore = inference_semaphore
        app.state.live_manager = live_manager
        app.state.auth_limiter = SlidingWindowRateLimiter(cfg.auth_rate_limit_per_min, 60)
        app.state.upload_limiter = SlidingWindowRateLimiter(cfg.upload_rate_limit_per_min, 60)

        logger.info("Enhanced IDS API started (env=%s)", cfg.env)
        try:
            yield
        finally:
            await live_manager.stop()
            pending = list(app.state.background_tasks)
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
            await engine.dispose()
            logger.info("Enhanced IDS API stopped cleanly")

    app = FastAPI(
        title="Enhanced IDS API",
        version="2.0.0",
        description="CICIDS2017 CNN-BiGRU-Attention Network Intrusion Detection API",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    )

    @app.middleware("http")
    async def request_id_logging_middleware(request: Request, call_next):
        req_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        token = request_id_ctx.set(req_id)
        start = time.perf_counter()
        try:
            response = await call_next(request)
        finally:
            duration_ms = round((time.perf_counter() - start) * 1000.0, 2)
            request_id_ctx.reset(token)
        response.headers["X-Request-ID"] = req_id
        logger.info(
            "http_request method=%s path=%s status=%s duration_ms=%s request_id=%s",
            request.method,
            request.url.path,
            response.status_code,
            duration_ms,
            req_id,
        )
        return response

    @app.exception_handler(HTTPException)
    async def structured_http_exception_handler(_request: Request, exc: HTTPException):
        if isinstance(exc.detail, dict) and "missing_columns" in exc.detail:
            return JSONResponse(status_code=exc.status_code, content=exc.detail)
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})

    @app.exception_handler(MissingColumnsError)
    async def missing_columns_handler(_request: Request, exc: MissingColumnsError):
        return JSONResponse(
            status_code=422,
            content={"detail": str(exc), "missing_columns": exc.missing},
        )

    app.include_router(health_router.router)
    app.include_router(auth_router.router)
    app.include_router(analyses_router.router)
    app.include_router(settings_router.router)
    app.include_router(live_router.router)
    app.include_router(alerts_router.router)
    return app


app = create_app()
