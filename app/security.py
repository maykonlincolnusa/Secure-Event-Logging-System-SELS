import hashlib
import hmac
import json
from datetime import datetime, timezone
from typing import Any


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def normalize_datetime(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_payload_hash(payload: dict[str, Any]) -> str:
    canonical_payload = canonical_json(payload).encode("utf-8")
    return hashlib.sha256(canonical_payload).hexdigest()


def signature_payload(event_id: str, timestamp: str, payload_hash: str) -> bytes:
    return f"{event_id}:{timestamp}:{payload_hash}".encode("utf-8")


def sign_payload(event_id: str, timestamp: str, payload_hash: str, secret: str) -> str:
    return hmac.new(
        secret.encode("utf-8"),
        signature_payload(event_id, timestamp, payload_hash),
        hashlib.sha256,
    ).hexdigest()


def verify_signature(
    signature: str,
    event_id: str,
    timestamp: str,
    payload_hash: str,
    secret: str,
) -> bool:
    expected = sign_payload(event_id, timestamp, payload_hash, secret)
    return hmac.compare_digest(signature, expected)


def compute_chain_hash(
    previous_hash: str,
    payload_hash: str,
    signature: str,
    event_id: str,
    timestamp: str,
) -> str:
    raw = f"{previous_hash}:{payload_hash}:{signature}:{event_id}:{timestamp}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()

