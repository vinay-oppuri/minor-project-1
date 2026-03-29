from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field


class CloudLogEvent(BaseModel):
    timestamp: datetime
    provider: Literal["aws", "azure", "gcp", "unknown"] = "unknown"
    account_id: str = "unknown"
    region: str = "unknown"
    service: str = "unknown"
    event_name: str = "unknown"
    action: str = "unknown"
    principal_id: str = "unknown"
    access_key_id: str = "unknown"
    source_ip: str = "unknown"
    user_agent: str = "unknown"
    status_code: int | None = None
    trace_id: str = "unknown"
    message: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class ResourceMetricPoint(BaseModel):
    timestamp: datetime
    provider: Literal["aws", "azure", "gcp", "unknown"] = "unknown"
    account_id: str = "unknown"
    region: str = "unknown"
    service: str = "unknown"
    instance_id: str = "unknown"
    cpu_pct: float = Field(ge=0.0, le=100.0)
    memory_pct: float = Field(ge=0.0, le=100.0)
    io_wait_pct: float = Field(ge=0.0, le=100.0)
    request_rate: float = Field(ge=0.0)
    network_egress_mb: float = Field(ge=0.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class MaintenanceWindow(BaseModel):
    start_utc: datetime
    end_utc: datetime
    reason: str = "scheduled-maintenance"

    def is_active(self, now: datetime) -> bool:
        return self.start_utc <= now <= self.end_utc


class SuppressionConfig(BaseModel):
    ci_cd_service_accounts: set[str] = Field(default_factory=set)
    healthcheck_keywords: list[str] = Field(
        default_factory=lambda: ["healthcheck", "heartbeat", "readinessprobe", "livenessprobe"]
    )
    maintenance_windows: list[MaintenanceWindow] = Field(default_factory=list)


class DetectionRequest(BaseModel):
    source: str = "runtime"
    logs: list[dict[str, Any] | str] = Field(default_factory=list)
    metrics: list[dict[str, Any]] = Field(default_factory=list)
    tags: dict[str, str] = Field(default_factory=dict)


class VectorResult(BaseModel):
    name: Literal["identity", "resource", "sequence"]
    score: float = Field(ge=0.0, le=1.0)
    triggered: bool
    reason: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class AnomalyAlert(BaseModel):
    alert_id: str
    timestamp: datetime
    source: str
    severity: Literal["Critical", "High", "Medium", "Low"]
    mitigation_hint: str
    confidence_score: float = Field(ge=0.0, le=1.0)
    vectors_triggered: list[str]
    vectors: list[VectorResult]
    tags: dict[str, str] = Field(default_factory=dict)
    suppressed: bool = False
    suppression_reason: str | None = None


class DetectionResponse(BaseModel):
    source: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    processed_logs: int
    processed_metrics: int
    suppressed_events: int
    alerts: list[AnomalyAlert]
    vector_summary: dict[str, Any] = Field(default_factory=dict)
