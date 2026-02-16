from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class SecurityEventIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str = Field(min_length=1, max_length=100)
    type: str = Field(min_length=1, max_length=100)
    severity: Severity = "MEDIUM"
    actor: str | None = Field(default=None, max_length=200)
    message: str = Field(min_length=1, max_length=2000)
    payload: dict[str, Any] = Field(default_factory=dict)
    occurred_at: datetime | None = None


class SecurityEventRecord(SecurityEventIn):
    event_id: str
    timestamp: datetime
    payload_hash: str
    signature: str
    previous_hash: str
    chain_hash: str
    key_version: str


class IntegrityIssue(BaseModel):
    event_id: str
    field: str
    expected: str
    actual: str
    reason: str


class IntegrityReport(BaseModel):
    valid: bool
    checked_events: int
    issues: list[IntegrityIssue]


class ComplianceReport(BaseModel):
    timeframe_start: datetime | None
    timeframe_end: datetime | None
    total_events: int
    by_severity: dict[str, int]
    by_type: dict[str, int]
    by_source: dict[str, int]


class TamperRequest(BaseModel):
    message: str = Field(min_length=1, max_length=2000)

