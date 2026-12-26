"""SQLite-backed event correlation and missing-event timeout handling.

Research prototype only. SQLite durability is single-node; it is not a
distributed consensus, tamper-proof audit, or production containment system.
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from discrepancy_monitor import DiscrepancyMonitor, Evidence, Finding, mac


class DurableMonitorStore:
    def __init__(self, path: str, monitor: DiscrepancyMonitor,
                 missing_timeout_seconds: int = 10):
        if missing_timeout_seconds < 1:
            raise ValueError("missing timeout must be positive")
        self.path = str(path)
        self.monitor = monitor
        self.missing_timeout_seconds = int(missing_timeout_seconds)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        if self.path != ":memory:":
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
        return db

    def _init_db(self):
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS monitor_operations (
                    operation_id TEXT PRIMARY KEY,
                    expected_digest TEXT NOT NULL,
                    first_seen INTEGER NOT NULL,
                    deadline INTEGER NOT NULL,
                    state TEXT NOT NULL DEFAULT 'WAITING_FOR_EVIDENCE',
                    finding_reason TEXT,
                    finding_sources TEXT
                );
                CREATE TABLE IF NOT EXISTS monitor_evidence (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    operation_id TEXT NOT NULL REFERENCES monitor_operations(operation_id),
                    source TEXT NOT NULL,
                    event_json TEXT NOT NULL,
                    received_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_monitor_evidence_operation
                    ON monitor_evidence(operation_id, id);
                CREATE TABLE IF NOT EXISTS monitor_quarantine (
                    operation_id TEXT PRIMARY KEY,
                    reason TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    cleared_at INTEGER
                );
            """)

    @staticmethod
    def _event_json(event: Evidence) -> str:
        return json.dumps(event.__dict__, sort_keys=True, separators=(",", ":"))

    @staticmethod
    def _finding_dict(finding: Finding) -> dict[str, Any]:
        return {"operation_id": finding.operation_id, "reason": finding.reason,
                "sources": list(finding.sources)}

    def _persist_finding(self, db, operation_id: str, finding: Finding, now: int):
        db.execute(
            "UPDATE monitor_operations SET state='DISCREPANCY', finding_reason=?, "
            "finding_sources=? WHERE operation_id=?",
            (finding.reason, json.dumps(list(finding.sources)), operation_id),
        )
        db.execute(
            "INSERT INTO monitor_quarantine(operation_id,reason,created_at,cleared_at) "
            "VALUES(?,?,?,NULL) ON CONFLICT(operation_id) DO UPDATE SET "
            "reason=excluded.reason, created_at=excluded.created_at, cleared_at=NULL",
            (operation_id, finding.reason, now),
        )

    def _validate(self, event: Evidence, expected_digest: str, now: int):
        key = self.monitor.source_keys.get(event.source)
        if key is None or event.source not in self.monitor.REQUIRED:
            return "UNTRUSTED_OR_TAMPERED_EVIDENCE"
        if not __import__("hmac").compare_digest(
                mac(key, event.payload()), event.signature):
            return "UNTRUSTED_OR_TAMPERED_EVIDENCE"
        if event.observed_at > now or now - event.observed_at > self.monitor.max_age_seconds:
            return "STALE_OR_FUTURE_EVIDENCE"
        if event.request_digest != expected_digest:
            return "REQUEST_DIGEST_DISAGREEMENT"
        if (event.event_type, event.outcome) != self.monitor.REQUIRED[event.source]:
            return "UNEXPECTED_" + event.source.upper() + "_STATE"
        return None

    def ingest(self, event: Evidence, expected_digest: str, now: int | None = None):
        now = int(time.time()) if now is None else int(now)
        op = event.operation_id
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT * FROM monitor_operations WHERE operation_id=?", (op,)
            ).fetchone()
            if row is None:
                db.execute(
                    "INSERT INTO monitor_operations(operation_id,expected_digest,first_seen,deadline) "
                    "VALUES(?,?,?,?)",
                    (op, expected_digest, now, now + self.missing_timeout_seconds),
                )
            elif row["expected_digest"] != expected_digest:
                events = self._load_events(db, op)
                finding = Finding(op, "EXPECTED_DIGEST_DISAGREEMENT",
                                  tuple(sorted({e.source for e in events} | {event.source})))
                db.execute(
                    "INSERT INTO monitor_evidence(operation_id,source,event_json,received_at) "
                    "VALUES(?,?,?,?)", (op, event.source, self._event_json(event), now)
                )
                self._persist_finding(db, op, finding, now)
                db.commit()
                return self.status(op)

            db.execute(
                "INSERT INTO monitor_evidence(operation_id,source,event_json,received_at) "
                "VALUES(?,?,?,?)", (op, event.source, self._event_json(event), now)
            )
            rows = db.execute(
                "SELECT source FROM monitor_evidence WHERE operation_id=?", (op,)
            ).fetchall()
            sources = [r["source"] for r in rows]
            events = self._load_events(db, op)

            invalid = self._validate(event, expected_digest, now)
            if invalid:
                finding = Finding(op, invalid, tuple(sorted(set(sources))))
                self._persist_finding(db, op, finding, now)
            elif len(sources) != len(set(sources)):
                finding = Finding(op, "DUPLICATE_SOURCE_EVIDENCE", tuple(sorted(set(sources))))
                self._persist_finding(db, op, finding, now)
            elif set(sources) == set(self.monitor.REQUIRED):
                finding = self.monitor.evaluate(op, expected_digest, tuple(events), now)
                if finding:
                    self._persist_finding(db, op, finding, now)
                else:
                    db.execute(
                        "UPDATE monitor_operations SET state='CONSISTENT', "
                        "finding_reason=NULL, finding_sources=NULL WHERE operation_id=?", (op,)
                    )
            db.commit()
        return self.status(op)

    def _load_events(self, db, operation_id: str):
        rows = db.execute(
            "SELECT event_json FROM monitor_evidence WHERE operation_id=? ORDER BY id",
            (operation_id,),
        ).fetchall()
        return [Evidence(**json.loads(row["event_json"])) for row in rows]

    def sweep_timeouts(self, now: int | None = None):
        now = int(time.time()) if now is None else int(now)
        expired = []
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute(
                "SELECT operation_id FROM monitor_operations "
                "WHERE state='WAITING_FOR_EVIDENCE' AND deadline<=?", (now,)
            ).fetchall()
            for row in rows:
                op = row["operation_id"]
                events = self._load_events(db, op)
                received = {e.source for e in events}
                missing = [s for s in self.monitor.REQUIRED if s not in received]
                reason = "MISSING_" + "_AND_".join(s.upper() for s in missing) + "_EVIDENCE"
                finding = Finding(op, reason, tuple(sorted(received)))
                self._persist_finding(db, op, finding, now)
                expired.append(op)
            db.commit()
        return expired

    def status(self, operation_id: str):
        with self._connect() as db:
            op = db.execute(
                "SELECT * FROM monitor_operations WHERE operation_id=?", (operation_id,)
            ).fetchone()
            if op is None:
                return {"operation_id": operation_id, "state": "NOT_FOUND"}
            sources = [r["source"] for r in db.execute(
                "SELECT source FROM monitor_evidence WHERE operation_id=? ORDER BY id",
                (operation_id,),
            ).fetchall()]
            result = {"operation_id": operation_id, "state": op["state"],
                      "received_sources": sources,
                      "deadline": op["deadline"],
                      "quarantined": db.execute(
                          "SELECT 1 FROM monitor_quarantine WHERE operation_id=? "
                          "AND cleared_at IS NULL", (operation_id,)
                      ).fetchone() is not None}
            if op["finding_reason"]:
                result["reason"] = op["finding_reason"]
                result["sources"] = json.loads(op["finding_sources"] or "[]")
            return result
