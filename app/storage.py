import json
import sqlite3
from pathlib import Path
from threading import Lock
from typing import Iterable

from app.models import SecurityEventRecord


class SqliteEventStore:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._lock = Lock()
        self._connection: sqlite3.Connection | None = None

    def initialize(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._connect()
        with self._lock:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    timestamp TEXT NOT NULL,
                    source TEXT NOT NULL,
                    type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    actor TEXT,
                    message TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    occurred_at TEXT,
                    payload_hash TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    chain_hash TEXT NOT NULL,
                    key_version TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_events_timestamp
                ON events(timestamp)
                """
            )
            conn.commit()

    def _connect(self) -> sqlite3.Connection:
        if self._connection is None:
            self._connection = sqlite3.connect(
                self.db_path,
                check_same_thread=False,
            )
            self._connection.row_factory = sqlite3.Row
        return self._connection

    def close(self) -> None:
        with self._lock:
            if self._connection is not None:
                self._connection.close()
                self._connection = None

    def insert_event(self, event: SecurityEventRecord) -> None:
        payload_json = json.dumps(event.payload, sort_keys=True, ensure_ascii=False)
        occurred_at = event.occurred_at.isoformat() if event.occurred_at else None

        conn = self._connect()
        with self._lock:
            conn.execute(
                """
                INSERT INTO events (
                    event_id, timestamp, source, type, severity, actor, message, payload_json,
                    occurred_at, payload_hash, signature, previous_hash, chain_hash, key_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.timestamp.isoformat(),
                    event.source,
                    event.type,
                    event.severity,
                    event.actor,
                    event.message,
                    payload_json,
                    occurred_at,
                    event.payload_hash,
                    event.signature,
                    event.previous_hash,
                    event.chain_hash,
                    event.key_version,
                ),
            )
            conn.commit()

    def last_chain_hash(self) -> str:
        conn = self._connect()
        row = conn.execute(
            "SELECT chain_hash FROM events ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return "GENESIS"
        return str(row["chain_hash"])

    def get_event(self, event_id: str) -> SecurityEventRecord | None:
        conn = self._connect()
        row = conn.execute(
            """
            SELECT event_id, timestamp, source, type, severity, actor, message, payload_json, occurred_at,
                   payload_hash, signature, previous_hash, chain_hash, key_version
            FROM events
            WHERE event_id = ?
            """,
            (event_id,),
        ).fetchone()
        if row is None:
            return None
        return self._row_to_record(row)

    def list_events(self, limit: int, offset: int) -> list[SecurityEventRecord]:
        conn = self._connect()
        rows = conn.execute(
            """
            SELECT event_id, timestamp, source, type, severity, actor, message, payload_json, occurred_at,
                   payload_hash, signature, previous_hash, chain_hash, key_version
            FROM events
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            (limit, offset),
        ).fetchall()
        return [self._row_to_record(row) for row in rows]

    def iter_events_chronological(self) -> Iterable[SecurityEventRecord]:
        conn = self._connect()
        rows = conn.execute(
            """
            SELECT event_id, timestamp, source, type, severity, actor, message, payload_json, occurred_at,
                   payload_hash, signature, previous_hash, chain_hash, key_version
            FROM events
            ORDER BY id ASC
            """
        ).fetchall()
        return [self._row_to_record(row) for row in rows]

    def events_between(
        self,
        start_iso: str | None,
        end_iso: str | None,
    ) -> list[SecurityEventRecord]:
        conn = self._connect()
        if start_iso and end_iso:
            rows = conn.execute(
                """
                SELECT event_id, timestamp, source, type, severity, actor, message, payload_json, occurred_at,
                       payload_hash, signature, previous_hash, chain_hash, key_version
                FROM events
                WHERE timestamp >= ? AND timestamp <= ?
                ORDER BY id ASC
                """,
                (start_iso, end_iso),
            ).fetchall()
        elif start_iso:
            rows = conn.execute(
                """
                SELECT event_id, timestamp, source, type, severity, actor, message, payload_json, occurred_at,
                       payload_hash, signature, previous_hash, chain_hash, key_version
                FROM events
                WHERE timestamp >= ?
                ORDER BY id ASC
                """,
                (start_iso,),
            ).fetchall()
        elif end_iso:
            rows = conn.execute(
                """
                SELECT event_id, timestamp, source, type, severity, actor, message, payload_json, occurred_at,
                       payload_hash, signature, previous_hash, chain_hash, key_version
                FROM events
                WHERE timestamp <= ?
                ORDER BY id ASC
                """,
                (end_iso,),
            ).fetchall()
        else:
            return list(self.iter_events_chronological())

        return [self._row_to_record(row) for row in rows]

    def tamper_message(self, event_id: str, message: str) -> bool:
        conn = self._connect()
        with self._lock:
            cursor = conn.execute(
                "UPDATE events SET message = ? WHERE event_id = ?",
                (message, event_id),
            )
            conn.commit()
            return cursor.rowcount > 0

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> SecurityEventRecord:
        payload = json.loads(row["payload_json"])
        return SecurityEventRecord(
            event_id=row["event_id"],
            timestamp=row["timestamp"],
            source=row["source"],
            type=row["type"],
            severity=row["severity"],
            actor=row["actor"],
            message=row["message"],
            payload=payload,
            occurred_at=row["occurred_at"],
            payload_hash=row["payload_hash"],
            signature=row["signature"],
            previous_hash=row["previous_hash"],
            chain_hash=row["chain_hash"],
            key_version=row["key_version"],
        )
