from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class SecurityEventContract(BaseModel):
    event_id: str = Field(description="Unique event identifier (UUID).")
    timestamp: datetime = Field(description="Server-generated event timestamp in ISO-8601 format.")
    source: str = Field(description="System/service emitting the event.")
    type: str = Field(description="Event classification, e.g. login, transaction, access.")
    severity: Severity
    actor: str | None = None
    message: str
    payload: dict[str, Any] = Field(default_factory=dict)
    signature: str = Field(description="HMAC signature of event_id + timestamp + payload_hash.")
    payload_hash: str = Field(description="SHA-256 hash of canonical event payload.")
    previous_hash: str = Field(description="Chain hash from previous event, or GENESIS.")
    chain_hash: str = Field(description="Current event chain hash.")
    key_version: str = Field(description="Identifier of the key used for signing.")
