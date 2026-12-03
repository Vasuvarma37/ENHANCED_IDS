"""Async SQLAlchemy database engine and session management (SQLite default, Postgres-ready)."""

from __future__ import annotations

from pathlib import Path
from typing import AsyncGenerator

from sqlalchemy import event, inspect, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass


def build_engine(database_url: str) -> AsyncEngine:
    connect_args = {}
    if database_url.startswith("sqlite"):
        # Ensure parent dir exists for file-backed SQLite DBs
        if ":///" in database_url and not database_url.endswith(":memory:"):
            db_file = Path(database_url.split(":///", 1)[1])
            db_file.parent.mkdir(parents=True, exist_ok=True)
        connect_args["timeout"] = 30

    engine = create_async_engine(database_url, echo=False, future=True, connect_args=connect_args)

    if database_url.startswith("sqlite"):
        @event.listens_for(engine.sync_engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record):
            cur = dbapi_connection.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA synchronous=NORMAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

    return engine


def build_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


async def ensure_schema_migrations(engine: AsyncEngine) -> None:
    """Idempotently add new columns when upgrading an existing SQLite/Postgres database."""
    migrations = (
        (
            "app_settings",
            "attribution_method",
            "ALTER TABLE app_settings ADD COLUMN attribution_method VARCHAR(32) NOT NULL DEFAULT 'gradient_x_input'",
        ),
        (
            "analyses",
            "attribution_method",
            "ALTER TABLE analyses ADD COLUMN attribution_method VARCHAR(32) NOT NULL DEFAULT 'gradient_x_input'",
        ),
    )

    def _apply(sync_conn) -> None:
        insp = inspect(sync_conn)
        for table_name, col_name, ddl in migrations:
            if not insp.has_table(table_name):
                continue
            existing = {c["name"] for c in insp.get_columns(table_name)}
            if col_name not in existing:
                sync_conn.execute(text(ddl))

    async with engine.begin() as conn:
        await conn.run_sync(_apply)


async def get_db_session(session_factory: async_sessionmaker[AsyncSession]) -> AsyncGenerator[AsyncSession, None]:
    async with session_factory() as session:
        yield session

