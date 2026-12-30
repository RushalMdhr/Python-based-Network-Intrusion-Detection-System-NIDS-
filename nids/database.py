"""SQLite persistence for security alerts and periodic traffic history."""

from datetime import datetime, timezone
from contextlib import contextmanager
import json
from pathlib import Path
import sqlite3
from typing import Any
from collections.abc import Iterator

from nids.models import SecurityAlert


class NidsDatabase:
    def __init__(self, path: str | Path = "nids.db") -> None:
        self.path = str(path)
        if not self.path:
            raise ValueError("database path must not be empty")
        self._memory_connection = (
            sqlite3.connect(":memory:") if self.path == ":memory:" else None
        )

    def initialize(self) -> None:
        """Create the schema if it does not exist."""
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    rule TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    destination_ip TEXT NOT NULL,
                    message TEXT NOT NULL,
                    detected_ports_json TEXT NOT NULL DEFAULT '[]',
                    details_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_alerts_timestamp
                    ON alerts(timestamp);
                CREATE TABLE IF NOT EXISTS traffic_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    packet_count INTEGER NOT NULL,
                    packets_per_second REAL NOT NULL,
                    snapshot_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_traffic_history_timestamp
                    ON traffic_history(timestamp);
                """
            )
            alert_columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(alerts)").fetchall()
            }
            if "detected_ports_json" not in alert_columns:
                connection.execute(
                    "ALTER TABLE alerts ADD COLUMN detected_ports_json "
                    "TEXT NOT NULL DEFAULT '[]'"
                )

    def save_alert(self, alert: SecurityAlert) -> int:
        with self._connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO alerts (
                    timestamp, severity, rule, source_ip, destination_ip,
                    message, detected_ports_json, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.timestamp,
                    alert.severity,
                    alert.rule,
                    alert.source_ip,
                    alert.destination_ip,
                    alert.message,
                    json.dumps(alert.detected_ports),
                    json.dumps(alert.details, sort_keys=True),
                ),
            )
            return int(cursor.lastrowid)

    def save_traffic_history(
        self, snapshot: dict[str, object], timestamp: str | None = None
    ) -> int:
        packet_count = snapshot.get("packet_count")
        packets_per_second = snapshot.get("packets_per_second")
        if not isinstance(packet_count, int) or packet_count < 0:
            raise ValueError("snapshot packet_count must be a non-negative integer")
        if (
            isinstance(packets_per_second, bool)
            or not isinstance(packets_per_second, (int, float))
            or packets_per_second < 0
        ):
            raise ValueError("snapshot packets_per_second must be non-negative")
        recorded_at = timestamp or datetime.now(timezone.utc).isoformat()
        with self._connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO traffic_history (
                    timestamp, packet_count, packets_per_second, snapshot_json
                ) VALUES (?, ?, ?, ?)
                """,
                (
                    recorded_at,
                    packet_count,
                    float(packets_per_second),
                    json.dumps(snapshot, sort_keys=True),
                ),
            )
            return int(cursor.lastrowid)

    def recent_alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        if limit <= 0:
            raise ValueError("limit must be greater than zero")
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT id, timestamp, severity, rule, source_ip, destination_ip,
                       message, detected_ports_json, details_json
                FROM alerts ORDER BY id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "id": row["id"],
                "timestamp": row["timestamp"],
                "severity": row["severity"],
                "rule": row["rule"],
                "source_ip": row["source_ip"],
                "destination_ip": row["destination_ip"],
                "message": row["message"],
                "detected_ports": json.loads(row["detected_ports_json"]),
                "details": json.loads(row["details_json"]),
            }
            for row in rows
        ]

    def recent_traffic_history(self, limit: int = 50) -> list[dict[str, Any]]:
        if limit <= 0:
            raise ValueError("limit must be greater than zero")
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT id, timestamp, packet_count, packets_per_second, snapshot_json
                FROM traffic_history ORDER BY id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "id": row["id"],
                "timestamp": row["timestamp"],
                "packet_count": row["packet_count"],
                "packets_per_second": row["packets_per_second"],
                "snapshot": json.loads(row["snapshot_json"]),
            }
            for row in rows
        ]

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        connection = self._memory_connection
        if connection is None:
            connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            if self._memory_connection is None:
                connection.close()
