"""Application settings loaded strictly from environment variables."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict


_BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(_BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: str = "development"
    app_name: str = "Enhanced IDS"

    model_path: str = str(_BASE_DIR / "backend_artifacts" / "enhanced_ids_cnn_bigru_attention.keras")
    spec_path: str = str(_BASE_DIR / "backend_artifacts" / "preprocessing_spec.json")
    training_stats_path: str = str(_BASE_DIR / "backend_artifacts" / "training_feature_stats.csv")
    data_dir: str = str(_BASE_DIR / "data")

    database_url: str = f"sqlite+aiosqlite:///{(_BASE_DIR / 'data' / 'ids.db').as_posix()}"

    jwt_secret_key: str = "dev-only-change-me-in-production-32bytes"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 480

    admin_username: str = "admin"
    admin_password: str = "change-me-admin"
    analyst_username: str = "analyst"
    analyst_password: str = "change-me-analyst"

    max_upload_mb: int = 500
    pcap_extract_timeout_sec: int = 120
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    auth_rate_limit_per_min: int = 30
    upload_rate_limit_per_min: int = 20

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    def validate_production_secrets(self) -> None:
        if self.env.lower() == "production":
            if "change-me" in self.jwt_secret_key or len(self.jwt_secret_key) < 32:
                raise RuntimeError("JWT_SECRET_KEY must be >= 32 chars and not default in production.")
            if "change-me" in self.admin_password or "change-me" in self.analyst_password:
                raise RuntimeError("ADMIN_PASSWORD and ANALYST_PASSWORD must be overridden in production.")


@lru_cache
def get_settings() -> Settings:
    return Settings()
