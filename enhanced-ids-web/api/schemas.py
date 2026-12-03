"""Pydantic v2 API schemas for Enhanced IDS (Phase 1 + Phase 2)."""

from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------
class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class UserInfo(BaseModel):
    username: str
    role: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserInfo


# ---------------------------------------------------------------------------
# Health & Settings
# ---------------------------------------------------------------------------
class HealthResponse(BaseModel):
    status: str


class ReadyResponse(BaseModel):
    status: str
    database: str
    model_loaded: bool
    model_name: str = "CNN-BiGRU-Attention"


class SeverityRules(BaseModel):
    critical_min_score: float = Field(default=0.95, ge=0.0, le=1.0)
    critical_min_flows: int = Field(default=10, ge=1)
    high_min_score: float = Field(default=0.85, ge=0.0, le=1.0)
    high_min_flows: int = Field(default=3, ge=1)
    medium_min_score: float = Field(default=0.60, ge=0.0, le=1.0)
    high_risk_classes: List[str] = Field(
        default_factory=lambda: ["DDoS", "DoS Hulk", "Bot", "Web Attack"]
    )


AttributionMethodKey = Literal["gradient_x_input", "shap_gradient"]


class SettingsResponse(BaseModel):
    benign_boost: float
    alert_retention_days: int
    drift_z_threshold: float
    severity_rules: SeverityRules
    max_upload_mb: int
    classes: List[str]
    selected_feature_count: int
    attribution_method: AttributionMethodKey = "gradient_x_input"


class SettingsUpdateRequest(BaseModel):
    benign_boost: Optional[float] = Field(default=None, ge=1.0, le=100.0)
    alert_retention_days: Optional[int] = Field(default=None, ge=1, le=3650)
    drift_z_threshold: Optional[float] = Field(default=None, ge=0.2, le=10.0)
    attribution_method: Optional[AttributionMethodKey] = None
    severity_rules: Optional[SeverityRules] = None


# ---------------------------------------------------------------------------
# Feature Drift
# ---------------------------------------------------------------------------
class DriftingFeatureItem(BaseModel):
    feature: str
    sample_mean: float
    train_mean: float
    sample_std: float
    train_std: float
    z_shift: float
    std_ratio: float
    out_of_range_frac: float


class FeatureDriftReport(BaseModel):
    high_drift: bool
    sample_flows: int
    z_threshold: float
    mean_selected_z: float
    drifting_selected_count: int
    total_selected_count: int
    top_drifting_features: List[DriftingFeatureItem] = Field(default_factory=list)
    message: str


# ---------------------------------------------------------------------------
# Analysis summary / evaluation / findings / flows
# ---------------------------------------------------------------------------
class FeatureContribution(BaseModel):
    feature: str
    value: float
    attribution: float


class FlowShapResponse(BaseModel):
    method: str = "SHAP (KernelExplainer)"
    predicted_class: str
    predicted_probability: float
    base_value: float
    shap_sum: float
    contributions: List[FeatureContribution]


class AggregatedFeatureContribution(BaseModel):
    feature: str
    flagged_occurrences: int
    mean_abs_attribution: float
    mean_attribution: float


class TopSourceIP(BaseModel):
    source_ip: str
    flagged_count: int
    total_count: int


class TimelinePoint(BaseModel):
    bucket: str
    total: int
    flagged: int


class AnalysisFinding(BaseModel):
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    predicted_class: str
    flow_count: int
    max_attack_score: float
    mean_attack_score: float
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    advisory_action: str


class ConfusionMatrixPayload(BaseModel):
    labels: List[str]
    matrix: List[List[int]]


class EvaluationMetrics(BaseModel):
    labelled_rows: int
    accuracy: float
    false_alarm_rate: Optional[float] = None
    per_class_recall: Dict[str, float]
    per_class_support: Dict[str, int]
    confusion_matrix: ConfusionMatrixPayload
    unmapped_labels: List[str] = Field(default_factory=list)


class AnalysisSummary(BaseModel):
    total_rows: int
    invalid_value_rows: int
    flagged_count: int
    flagged_pct: float
    class_counts: Dict[str, int]
    has_ip_columns: bool
    has_timestamp_column: bool
    top_source_ips: Optional[List[TopSourceIP]] = None
    timeline: Optional[List[TimelinePoint]] = None
    top_contributing_features: List[AggregatedFeatureContribution] = Field(default_factory=list)
    feature_drift: Optional[FeatureDriftReport] = None
    attribution_method: str = "feature attribution (gradient x input)"


class AnalysisCreatedResponse(BaseModel):
    job_id: str
    status: str


class AnalysisListItem(BaseModel):
    id: str
    original_filename: str
    source_type: str
    status: str
    progress_processed: int
    progress_total: int
    total_rows: int
    flagged_count: int
    invalid_value_rows: int
    created_by: str
    created_at: datetime
    completed_at: Optional[datetime] = None


class AnalysisDetailResponse(BaseModel):
    id: str
    original_filename: str
    source_type: str
    status: str
    progress_processed: int
    progress_total: int
    error_message: Optional[str] = None
    created_by: str
    created_at: datetime
    completed_at: Optional[datetime] = None
    summary: Optional[AnalysisSummary] = None
    findings: List[AnalysisFinding] = Field(default_factory=list)
    evaluation: Optional[EvaluationMetrics] = None
    attribution_method: str = "feature attribution (gradient x input)"


class FlowRecord(BaseModel):
    id: int
    row_index: int
    flow_id: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    timestamp: Optional[str] = None
    predicted_class: str
    attack_score: float
    confidence: float
    flagged: bool
    true_label: Optional[str] = None
    had_invalid_values: bool
    top_features: Optional[List[FeatureContribution]] = None


class FlowsPageResponse(BaseModel):
    items: List[FlowRecord]
    total: int
    page: int
    page_size: int
    total_pages: int
    attribution_method: str = "feature attribution (gradient x input)"


class MissingColumnsDetail(BaseModel):
    detail: str
    missing_columns: List[str]


# ---------------------------------------------------------------------------
# Phase 2: Live Capture / Replay / Alerts
# ---------------------------------------------------------------------------
class NetworkInterfaceItem(BaseModel):
    name: str
    label: Optional[str] = None
    is_up: bool


class ReplaySourceItem(BaseModel):
    id: str
    label: str
    source_type: Literal["csv", "pcap"]


class LiveInterfacesResponse(BaseModel):
    interfaces: List[NetworkInterfaceItem]
    can_capture_live: bool
    privilege_note: str
    replay_sources: List[ReplaySourceItem]


class LiveStartRequest(BaseModel):
    mode: Literal["live", "replay"] = "replay"
    interface: Optional[str] = None
    replay_source: Optional[str] = "parity_fixture"
    rate_fps: float = Field(default=10.0, ge=0.5, le=500.0)
    loop: bool = False


class LiveFpsPoint(BaseModel):
    timestamp: str
    flows_per_sec: float
    flagged_per_sec: float


class LiveFlowEvent(BaseModel):
    event_id: Optional[str] = None
    flow_id: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    timestamp: Optional[str] = None
    predicted_class: str
    attack_score: float
    confidence: float
    flagged: bool
    attribution_method: Optional[str] = None
    top_features: Optional[List[FeatureContribution]] = None


class LiveStatusResponse(BaseModel):
    running: bool
    mode: Optional[str] = None
    interface: Optional[str] = None
    replay_source: Optional[str] = None
    rate_fps: float = 0.0
    total_flows_processed: int = 0
    total_flagged_flows: int = 0
    current_fps: float = 0.0
    last_error: Optional[str] = None
    started_at: Optional[datetime] = None
    drift_warning: Optional[FeatureDriftReport] = None
    fps_history: List[LiveFpsPoint] = Field(default_factory=list)
    recent_flows: List[LiveFlowEvent] = Field(default_factory=list)


AlertStatusType = Literal["new", "acknowledged", "false_positive", "resolved"]
AlertSeverityType = Literal["low", "medium", "high", "critical"]


class AlertRecord(BaseModel):
    id: str
    bucket_start: datetime
    source_ip: str
    destination_ip: str
    predicted_class: str
    severity: AlertSeverityType
    status: AlertStatusType
    flow_count: int
    max_attack_score: float
    mean_attack_score: float
    sample_flow_id: Optional[str] = None
    top_features: Optional[List[FeatureContribution]] = None
    advisory_action: str
    analyst_notes: str
    first_seen: datetime
    last_seen: datetime
    updated_at: datetime


class AlertsPageResponse(BaseModel):
    items: List[AlertRecord]
    total: int
    page: int
    page_size: int
    total_pages: int
    attribution_method: str = "feature attribution (gradient x input)"


class AlertUpdateRequest(BaseModel):
    status: Optional[AlertStatusType] = None
    analyst_notes: Optional[str] = Field(default=None, max_length=2000)


class AlertStatsResponse(BaseModel):
    total: int
    by_status: Dict[str, int]
    by_severity: Dict[str, int]
    by_class: Dict[str, int]
    bucket_trend: List[Dict[str, object]]


class PruneResponse(BaseModel):
    deleted_count: int
    retention_days: int
