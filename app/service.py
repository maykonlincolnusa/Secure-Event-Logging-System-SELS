from collections import Counter
from datetime import datetime
from uuid import uuid4

from app.models import (
    ComplianceReport,
    IntegrityIssue,
    IntegrityReport,
    SecurityEventIn,
    SecurityEventRecord,
)
from app.security import (
    compute_chain_hash,
    compute_payload_hash,
    normalize_datetime,
    sign_payload,
    utc_now,
    verify_signature,
)
from app.storage import SqliteEventStore


class EventService:
    def __init__(self, store: SqliteEventStore, hmac_secret: str, key_version: str) -> None:
        self.store = store
        self.hmac_secret = hmac_secret
        self.key_version = key_version

    def ingest_event(self, event: SecurityEventIn) -> SecurityEventRecord:
        event_id = str(uuid4())
        timestamp = utc_now()
        timestamp_iso = timestamp.isoformat()
        previous_hash = self.store.last_chain_hash()

        event_payload = {
            "source": event.source,
            "type": event.type,
            "severity": event.severity,
            "actor": event.actor,
            "message": event.message,
            "payload": event.payload,
            "occurred_at": normalize_datetime(event.occurred_at),
        }
        payload_hash = compute_payload_hash(event_payload)
        signature = sign_payload(
            event_id=event_id,
            timestamp=timestamp_iso,
            payload_hash=payload_hash,
            secret=self.hmac_secret,
        )
        chain_hash = compute_chain_hash(
            previous_hash=previous_hash,
            payload_hash=payload_hash,
            signature=signature,
            event_id=event_id,
            timestamp=timestamp_iso,
        )

        record = SecurityEventRecord(
            event_id=event_id,
            timestamp=timestamp,
            source=event.source,
            type=event.type,
            severity=event.severity,
            actor=event.actor,
            message=event.message,
            payload=event.payload,
            occurred_at=event.occurred_at,
            payload_hash=payload_hash,
            signature=signature,
            previous_hash=previous_hash,
            chain_hash=chain_hash,
            key_version=self.key_version,
        )
        self.store.insert_event(record)
        return record

    def list_events(self, limit: int, offset: int) -> list[SecurityEventRecord]:
        return self.store.list_events(limit=limit, offset=offset)

    def get_event(self, event_id: str) -> SecurityEventRecord | None:
        return self.store.get_event(event_id)

    def verify_integrity(self) -> IntegrityReport:
        events = list(self.store.iter_events_chronological())
        issues: list[IntegrityIssue] = []
        expected_previous_hash = "GENESIS"

        for event in events:
            event_payload = {
                "source": event.source,
                "type": event.type,
                "severity": event.severity,
                "actor": event.actor,
                "message": event.message,
                "payload": event.payload,
                "occurred_at": normalize_datetime(event.occurred_at),
            }
            expected_payload_hash = compute_payload_hash(event_payload)
            event_timestamp = normalize_datetime(event.timestamp)
            if event_timestamp is None:
                event_timestamp = event.timestamp.isoformat()

            if event.payload_hash != expected_payload_hash:
                issues.append(
                    IntegrityIssue(
                        event_id=event.event_id,
                        field="payload_hash",
                        expected=expected_payload_hash,
                        actual=event.payload_hash,
                        reason="Payload hash mismatch: event data was modified.",
                    )
                )

            if not verify_signature(
                signature=event.signature,
                event_id=event.event_id,
                timestamp=event_timestamp,
                payload_hash=event.payload_hash,
                secret=self.hmac_secret,
            ):
                issues.append(
                    IntegrityIssue(
                        event_id=event.event_id,
                        field="signature",
                        expected="valid_hmac_signature",
                        actual=event.signature,
                        reason="HMAC signature is invalid for this event.",
                    )
                )

            if event.previous_hash != expected_previous_hash:
                issues.append(
                    IntegrityIssue(
                        event_id=event.event_id,
                        field="previous_hash",
                        expected=expected_previous_hash,
                        actual=event.previous_hash,
                        reason="Chain link mismatch with prior event.",
                    )
                )

            expected_chain_hash = compute_chain_hash(
                previous_hash=event.previous_hash,
                payload_hash=event.payload_hash,
                signature=event.signature,
                event_id=event.event_id,
                timestamp=event_timestamp,
            )
            if event.chain_hash != expected_chain_hash:
                issues.append(
                    IntegrityIssue(
                        event_id=event.event_id,
                        field="chain_hash",
                        expected=expected_chain_hash,
                        actual=event.chain_hash,
                        reason="Computed chain hash does not match persisted value.",
                    )
                )

            expected_previous_hash = event.chain_hash

        return IntegrityReport(
            valid=len(issues) == 0,
            checked_events=len(events),
            issues=issues,
        )

    def compliance_report(
        self,
        start: datetime | None = None,
        end: datetime | None = None,
    ) -> ComplianceReport:
        start_iso = normalize_datetime(start)
        end_iso = normalize_datetime(end)
        events = self.store.events_between(start_iso=start_iso, end_iso=end_iso)

        severity_counter = Counter(event.severity for event in events)
        type_counter = Counter(event.type for event in events)
        source_counter = Counter(event.source for event in events)

        return ComplianceReport(
            timeframe_start=start,
            timeframe_end=end,
            total_events=len(events),
            by_severity=dict(severity_counter),
            by_type=dict(type_counter),
            by_source=dict(source_counter),
        )

    def tamper_event_message(self, event_id: str, message: str) -> bool:
        return self.store.tamper_message(event_id=event_id, message=message)

