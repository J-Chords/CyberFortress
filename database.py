"""SQLite persistence and non-destructive schema migration for CyberFortress."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


def utc_now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def finding_key(alert: dict[str, Any]) -> str:
    parts = [
        alert.get("pluginId", ""), alert.get("alert", alert.get("name", "Unknown")),
        alert.get("url", ""), alert.get("param", ""), alert.get("attack", ""),
    ]
    return hashlib.sha256("\x1f".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:24]


class Database:
    def __init__(self, path: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def init(self) -> None:
        with self.connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS assessments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    assessment_id TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL,
                    completed_at TEXT,
                    application_name TEXT NOT NULL,
                    target_url TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    scanner_config TEXT NOT NULL DEFAULT '{}',
                    lab_state TEXT NOT NULL,
                    status TEXT NOT NULL,
                    stage TEXT NOT NULL DEFAULT 'target-readiness',
                    error_message TEXT,
                    high_count INTEGER NOT NULL DEFAULT 0,
                    medium_count INTEGER NOT NULL DEFAULT 0,
                    low_count INTEGER NOT NULL DEFAULT 0,
                    info_count INTEGER NOT NULL DEFAULT 0,
                    total_alerts INTEGER NOT NULL DEFAULT 0,
                    alerts_json TEXT NOT NULL DEFAULT '[]',
                    urls_json TEXT NOT NULL DEFAULT '[]'
                );
                CREATE TABLE IF NOT EXISTS remediation_status (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    assessment_id TEXT NOT NULL,
                    finding_key TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'Open',
                    notes TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL,
                    UNIQUE(assessment_id, finding_key)
                );
                CREATE INDEX IF NOT EXISTS idx_assessments_created ON assessments(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_remediation_assessment ON remediation_status(assessment_id);
            """)

    def create_assessment(self, application_name: str, target_url: str, profile: str,
                          scanner_config: dict[str, Any], lab_state: str) -> dict[str, Any]:
        assessment_id = str(uuid.uuid4())
        with self.connect() as conn:
            conn.execute("""
                INSERT INTO assessments
                (assessment_id, created_at, application_name, target_url, profile,
                 scanner_config, lab_state, status, stage)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'Ready', 'target-readiness')
            """, (assessment_id, utc_now(), application_name, target_url, profile,
                  json.dumps(scanner_config, sort_keys=True), lab_state))
        return self.get_assessment(assessment_id)

    def update_assessment(self, assessment_id: str, **fields: Any) -> None:
        allowed = {"completed_at", "status", "stage", "error_message", "high_count",
                   "medium_count", "low_count", "info_count", "total_alerts",
                   "alerts_json", "urls_json"}
        values = {key: value for key, value in fields.items() if key in allowed}
        if not values:
            return
        sql = "UPDATE assessments SET " + ", ".join(f"{key}=?" for key in values) + " WHERE assessment_id=?"
        with self.connect() as conn:
            conn.execute(sql, (*values.values(), assessment_id))

    def complete_assessment(self, assessment_id: str, alerts: list[dict[str, Any]],
                            urls: list[str], status: str = "Completed") -> None:
        buckets = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0}
        for alert in alerts:
            risk = str(alert.get("risk", "Informational"))
            buckets[risk if risk in buckets else "Informational"] += 1
        self.update_assessment(
            assessment_id, completed_at=utc_now(), status=status, stage="report-availability",
            high_count=buckets["High"], medium_count=buckets["Medium"],
            low_count=buckets["Low"], info_count=buckets["Informational"],
            total_alerts=len(alerts), alerts_json=json.dumps(alerts), urls_json=json.dumps(urls),
        )

    @staticmethod
    def _hydrate(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if not row:
            return None
        item = dict(row)
        for source, target, default in (("alerts_json", "alerts", []), ("urls_json", "urls", []),
                                         ("scanner_config", "scanner", {})):
            try:
                item[target] = json.loads(item.get(source) or json.dumps(default))
            except (TypeError, json.JSONDecodeError):
                item[target] = default
        for alert in item["alerts"]:
            alert["finding_key"] = finding_key(alert)
        return item

    def get_assessment(self, identifier: str | int) -> dict[str, Any] | None:
        clause = "id=?" if isinstance(identifier, int) or str(identifier).isdigit() else "assessment_id=?"
        with self.connect() as conn:
            row = conn.execute(f"SELECT * FROM assessments WHERE {clause}", (identifier,)).fetchone()
        return self._hydrate(row)

    def list_assessments(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM assessments ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [self._hydrate(row) for row in rows]

    def set_remediation(self, assessment_id: str, key: str, status: str, notes: str) -> None:
        with self.connect() as conn:
            conn.execute("""
                INSERT INTO remediation_status (assessment_id, finding_key, status, notes, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(assessment_id, finding_key) DO UPDATE SET
                    status=excluded.status, notes=excluded.notes, updated_at=excluded.updated_at
            """, (assessment_id, key, status, notes, utc_now()))

    def remediation_map(self, assessment_id: str) -> dict[str, dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM remediation_status WHERE assessment_id=?", (assessment_id,)).fetchall()
        return {row["finding_key"]: dict(row) for row in rows}

    def status(self) -> dict[str, Any]:
        try:
            with self.connect() as conn:
                count = conn.execute("SELECT COUNT(*) FROM assessments").fetchone()[0]
            return {"status": "ready", "path": str(self.path), "assessments": count}
        except sqlite3.Error as exc:
            return {"status": "error", "path": str(self.path), "message": str(exc)}
