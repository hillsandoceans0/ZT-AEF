"""SQLite-backed event correlation, timeout detection, and containment outbox.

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
                CREATE TABLE IF NOT EXISTS monitor_containment_outbox (
                    operation_id TEXT PRIMARY KEY,
                    reason TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    last_attempt_at INTEGER,
                    last_result TEXT,
                    delivered_at INTEGER
                );
                CREATE INDEX IF NOT EXISTS idx_containment_pending
                    ON monitor_containment_outbox(delivered_at, created_at);
                CREATE TABLE IF NOT EXISTS monitor_experience_outbox (
                    operation_id TEXT PRIMARY KEY,
                    event_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    last_attempt_at INTEGER,
                    last_result TEXT,
                    delivered_at INTEGER,
                    next_attempt_at INTEGER NOT NULL DEFAULT 0,
                    lease_owner TEXT,
                    lease_until INTEGER,
                    dead_lettered_at INTEGER,
                    last_error TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_experience_pending
                    ON monitor_experience_outbox(delivered_at, dead_lettered_at, next_attempt_at, lease_until, created_at);
            """)
            columns = {row["name"] for row in db.execute(
                "PRAGMA table_info(monitor_experience_outbox)"
            ).fetchall()}
            migrations = {
                "next_attempt_at": "INTEGER NOT NULL DEFAULT 0",
                "lease_owner": "TEXT",
                "lease_until": "INTEGER",
                "dead_lettered_at": "INTEGER",
                "last_error": "TEXT",
            }
            for column, declaration in migrations.items():
                if column not in columns:
                    db.execute(
                        f"ALTER TABLE monitor_experience_outbox ADD COLUMN {column} {declaration}"
                    )
            db.execute("DROP INDEX IF EXISTS idx_experience_pending")
            db.execute("""CREATE INDEX IF NOT EXISTS idx_experience_pending
                ON monitor_experience_outbox(delivered_at, dead_lettered_at, next_attempt_at, lease_until, created_at)""")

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
        db.execute("""
            INSERT INTO monitor_containment_outbox
                (operation_id,reason,created_at,attempts,last_attempt_at,last_result,delivered_at)
            VALUES(?,?,?,0,NULL,NULL,NULL)
            ON CONFLICT(operation_id) DO UPDATE SET
                reason=excluded.reason,
                created_at=excluded.created_at,
                attempts=CASE WHEN monitor_containment_outbox.reason != excluded.reason
                              THEN 0 ELSE monitor_containment_outbox.attempts END,
                last_attempt_at=CASE WHEN monitor_containment_outbox.reason != excluded.reason
                                     THEN NULL ELSE monitor_containment_outbox.last_attempt_at END,
                last_result=CASE WHEN monitor_containment_outbox.reason != excluded.reason
                                 THEN NULL ELSE monitor_containment_outbox.last_result END,
                delivered_at=CASE WHEN monitor_containment_outbox.reason != excluded.reason
                                  THEN NULL ELSE monitor_containment_outbox.delivered_at END
        """, (operation_id, finding.reason, now))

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
                    resource_event = next(item for item in events if item.source == "resource")
                    db.execute(
                        """INSERT INTO monitor_experience_outbox
                           (operation_id,event_json,created_at,attempts,last_attempt_at,last_result,delivered_at)
                           VALUES(?,?,?,0,NULL,NULL,NULL)
                           ON CONFLICT(operation_id) DO NOTHING""",
                        (op, self._event_json(resource_event), now),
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

    def pending_containments(self):
        """Return durable quarantine deliveries that have not been acknowledged."""
        with self._connect() as db:
            rows = db.execute(
                "SELECT operation_id,reason,attempts,last_result FROM monitor_containment_outbox "
                "WHERE delivered_at IS NULL ORDER BY created_at,operation_id"
            ).fetchall()
            return [dict(row) for row in rows]

    def record_containment_attempt(self, operation_id: str, result: str,
                                   now: int | None = None):
        now = int(time.time()) if now is None else int(now)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "UPDATE monitor_containment_outbox SET attempts=attempts+1, "
                "last_attempt_at=?, last_result=?, "
                "delivered_at=CASE WHEN ?='APPLIED' THEN ? ELSE delivered_at END "
                "WHERE operation_id=? AND delivered_at IS NULL",
                (now, result, result, now, operation_id),
            )
            db.commit()
        return self.containment_status(operation_id)

    def containment_status(self, operation_id: str):
        with self._connect() as db:
            row = db.execute(
                "SELECT operation_id,reason,attempts,last_attempt_at,last_result,delivered_at "
                "FROM monitor_containment_outbox WHERE operation_id=?", (operation_id,)
            ).fetchone()
            return dict(row) if row else None

    def pending_experience_validations(self):
        """Compatibility inspection API; excludes acknowledged and dead-lettered rows."""
        now = int(time.time())
        with self._connect() as db:
            rows = db.execute(
                """SELECT operation_id,event_json,attempts,last_result,next_attempt_at,
                          lease_owner,lease_until
                   FROM monitor_experience_outbox
                   WHERE delivered_at IS NULL AND dead_lettered_at IS NULL
                   ORDER BY created_at,operation_id"""
            ).fetchall()
        return [{**dict(row), "event": Evidence(**json.loads(row["event_json"]))} for row in rows]

    def claim_experience_validations(self, worker_id: str, now: int | None = None,
                                     lease_seconds: int = 30, limit: int = 100,
                                     max_attempts: int = 10):
        """Atomically lease due outbox rows; expired leases are reclaimable."""
        if not isinstance(worker_id, str) or not worker_id.strip():
            raise ValueError("worker_id must be non-empty")
        if lease_seconds < 1 or limit < 1 or max_attempts < 1:
            raise ValueError("lease_seconds, limit and max_attempts must be positive")
        now = int(time.time()) if now is None else int(now)
        claimed = []
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """UPDATE monitor_experience_outbox
                   SET dead_lettered_at=?, lease_owner=NULL, lease_until=NULL,
                       last_error=COALESCE(last_error,'MAX_ATTEMPTS_EXCEEDED')
                   WHERE delivered_at IS NULL AND dead_lettered_at IS NULL
                     AND attempts>=? AND next_attempt_at<=?
                     AND (lease_until IS NULL OR lease_until<=?)""",
                (now, max_attempts, now, now),
            )
            rows = db.execute(
                """SELECT operation_id,event_json,attempts,last_result,next_attempt_at
                   FROM monitor_experience_outbox
                   WHERE delivered_at IS NULL AND dead_lettered_at IS NULL
                     AND attempts<? AND next_attempt_at<=?
                     AND (lease_until IS NULL OR lease_until<=?)
                   ORDER BY created_at,operation_id LIMIT ?""",
                (max_attempts, now, now, limit),
            ).fetchall()
            for row in rows:
                updated = db.execute(
                    """UPDATE monitor_experience_outbox
                       SET lease_owner=?,lease_until=?
                       WHERE operation_id=? AND delivered_at IS NULL
                         AND dead_lettered_at IS NULL
                         AND (lease_until IS NULL OR lease_until<=?)""",
                    (worker_id, now + lease_seconds, row["operation_id"], now),
                ).rowcount
                if updated == 1:
                    claimed.append({**dict(row), "lease_owner": worker_id,
                                    "lease_until": now + lease_seconds,
                                    "event": Evidence(**json.loads(row["event_json"]))})
            db.commit()
        return claimed

    def record_experience_validation_attempt(self, operation_id: str, result: str,
                                             now: int | None = None,
                                             worker_id: str | None = None,
                                             max_attempts: int = 10,
                                             max_backoff_seconds: int = 3600):
        if max_attempts < 1 or max_backoff_seconds < 1:
            raise ValueError("max_attempts and max_backoff_seconds must be positive")
        now = int(time.time()) if now is None else int(now)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                """SELECT attempts FROM monitor_experience_outbox
                   WHERE operation_id=? AND delivered_at IS NULL
                     AND dead_lettered_at IS NULL""", (operation_id,)
            ).fetchone()
            if row is None:
                db.commit()
                return self.experience_validation_status(operation_id)
            attempts = int(row["attempts"]) + 1
            dead_lettered = now if result != "VALIDATED" and attempts >= max_attempts else None
            delay = min(max_backoff_seconds, 2 ** max(0, attempts - 1))
            next_attempt = now if result == "VALIDATED" else now + delay
            where = "operation_id=? AND delivered_at IS NULL AND dead_lettered_at IS NULL"
            params = [attempts, now, result, result, now, next_attempt,
                      dead_lettered, None if result == "VALIDATED" else result,
                      operation_id]
            if worker_id is not None:
                where += " AND lease_owner=? AND lease_until>?"
                params.extend((worker_id, now))
            db.execute(
                f"""UPDATE monitor_experience_outbox SET attempts=?,
                    last_attempt_at=?,last_result=?,
                    delivered_at=CASE WHEN ?='VALIDATED' THEN ? ELSE delivered_at END,
                    next_attempt_at=?,dead_lettered_at=COALESCE(?,dead_lettered_at),
                    last_error=?,lease_owner=NULL,lease_until=NULL
                    WHERE {where}""",
                tuple(params),
            )
            db.commit()
        return self.experience_validation_status(operation_id)

    def experience_validation_status(self, operation_id: str):
        with self._connect() as db:
            row=db.execute(
                """SELECT operation_id,attempts,last_attempt_at,last_result,delivered_at,
                          next_attempt_at,lease_owner,lease_until,dead_lettered_at,last_error
                   FROM monitor_experience_outbox WHERE operation_id=?""",(operation_id,)
            ).fetchone()
        return dict(row) if row else None

    def latest_resource_evidence(self, operation_id: str):
        with self._connect() as db:
            row = db.execute(
                "SELECT event_json FROM monitor_evidence WHERE operation_id=? "
                "AND source='resource' ORDER BY id DESC LIMIT 1", (operation_id,)
            ).fetchone()
        return Evidence(**json.loads(row["event_json"])) if row else None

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
