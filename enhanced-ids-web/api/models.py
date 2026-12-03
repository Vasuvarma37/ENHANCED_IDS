"""SQLAlchemy ORM models for users, settings, analyses, flows, and persisted alerts."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from .database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


DEFAULT_SEVERITY_RULES = {
    "critical_min_score": 0.95,
    "critical_min_flows": 10,
    "high_min_score": 0.85,
    "high_min_flows": 3,
    "medium_min_score": 0.60,
    "high_risk_classes": ["DDoS", "DoS Hulk", "Bot", "Web Attack"],
}


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False)  # 'admin' | 'analyst'
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class AppSetting(Base):
    __tablename__ = "app_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    benign_boost: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    alert_retention_days: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    drift_z_threshold: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    attribution_method: Mapped[str] = mapped_column(String(32), nullable=False, default="gradient_x_input")
    severity_rules_json: Mapped[str] = mapped_column(
        Text, nullable=False, default=lambda: json.dumps(DEFAULT_SEVERITY_RULES)
    )
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)


class AnalysisJob(Base):
    __tablename__ = "analyses"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    source_type: Mapped[str] = mapped_column(String(16), nullable=False, default="csv")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="queued", index=True)
    progress_processed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    progress_total: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_rows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    invalid_value_rows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    flagged_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    summary_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    evaluation_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    findings_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    results_csv_path: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    attribution_method: Mapped[str] = mapped_column(String(32), nullable=False, default="gradient_x_input")
    created_by: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class AnalysisFlow(Base):
    __tablename__ = "analysis_flows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    analysis_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("analyses.id", ondelete="CASCADE"), nullable=False
    )
    row_index: Mapped[int] = mapped_column(Integer, nullable=False)
    flow_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    source_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    destination_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    source_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    destination_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    timestamp: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    predicted_class: Mapped[str] = mapped_column(String(64), nullable=False)
    attack_score: Mapped[float] = mapped_column(Float, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    flagged: Mapped[bool] = mapped_column(Boolean, nullable=False)
    true_label: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    had_invalid_values: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    top_features_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    __table_args__ = (
        Index("ix_flows_analysis_flagged_score", "analysis_id", "flagged", "attack_score"),
        Index("ix_flows_analysis_class", "analysis_id", "predicted_class"),
    )


class Alert(Base):
    """
    Persisted alerts grouped by (source_ip, destination_ip, predicted_class, bucket_5m).
    Never stores raw packet payloads.
    """

    __tablename__ = "alerts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    bucket_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    source_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    destination_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    predicted_class: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="medium", index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="new", index=True)
    flow_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    max_attack_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    mean_attack_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    sum_attack_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    sample_flow_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    top_features_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    advisory_action: Mapped[str] = mapped_column(Text, nullable=False)
    analyst_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)

    __table_args__ = (
        UniqueConstraint(
            "bucket_start",
            "source_ip",
            "destination_ip",
            "predicted_class",
            name="uq_alert_5m_bucket",
        ),
    )
