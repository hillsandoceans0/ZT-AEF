"""Persistent fail-closed resource quarantine latch for the v2.2 lab.

The resource receives only the monitor's Ed25519 public key. It cannot sign
commands or clear the latch; recovery requires out-of-band operator action.
"""
import json
import sqlite3
from pathlib import Path

from quarantine_signing import verify_quarantine_command


class ResourceQuarantine:
    def __init__(self, path: str, control_public_key: bytes, max_command_age: int = 60):
        if len(control_public_key) != 32:
            raise ValueError("resource quarantine Ed25519 public key is required")
        self.path = str(path)
        self.control_public_key = control_public_key
        self.max_command_age = int(max_command_age)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS quarantine_latch (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    active INTEGER NOT NULL,
                    operation_id TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    command_digest TEXT NOT NULL
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS resource_writes (
                    operation_id TEXT PRIMARY KEY,
                    request_digest TEXT NOT NULL,
                    body_json TEXT NOT NULL,
                    committed_at INTEGER NOT NULL
                )
            """)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=10000")
        if self.path != ":memory:":
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
        return db

    def apply(self, command: dict, now: int):
        if not isinstance(command, dict):
            raise ValueError("quarantine command must be an object")
        payload = command.get("payload")
        signature = command.get("signature")
        if not isinstance(payload, dict) or not isinstance(signature, str):
            raise ValueError("malformed quarantine command")
        required = ("operation_id", "reason", "issued_at")
        if any(k not in payload for k in required):
            raise ValueError("quarantine command missing required fields")
        if (not isinstance(payload["operation_id"], str) or not payload["operation_id"]
                or not isinstance(payload["reason"], str) or not payload["reason"]
                or not isinstance(payload["issued_at"], int)
                or isinstance(payload["issued_at"], bool)):
            raise ValueError("invalid quarantine command fields")
        if not verify_quarantine_command(self.control_public_key, payload, signature):
            raise PermissionError("quarantine command signature invalid")
        issued_at = payload["issued_at"]
        if issued_at > now or now - issued_at > self.max_command_age:
            raise PermissionError("quarantine command expired or from the future")
        import hashlib
        command_digest = hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False, allow_nan=False).encode("utf-8")
        ).hexdigest()
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""
                INSERT INTO quarantine_latch
                    (singleton,active,operation_id,reason,created_at,command_digest)
                VALUES(1,1,?,?,?,?)
                ON CONFLICT(singleton) DO UPDATE SET
                    active=1, operation_id=excluded.operation_id,
                    reason=excluded.reason, created_at=excluded.created_at,
                    command_digest=excluded.command_digest
            """, (payload["operation_id"], payload["reason"], issued_at, command_digest))
            db.commit()
        return self.status()

    def apply_write(self, operation_id: str, request_digest: str, body: dict, now: int):
        """Atomically enforce quarantine, reject replay, and commit the lab resource effect."""
        if not operation_id or not request_digest:
            raise ValueError("operation id and request digest are required")
        body_json = json.dumps(body, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=False, allow_nan=False)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            latch = db.execute(
                "SELECT active, operation_id, reason FROM quarantine_latch WHERE singleton=1"
            ).fetchone()
            if latch is not None and latch["active"]:
                db.rollback()
                return {"status": "QUARANTINED", "reason": latch["reason"],
                        "quarantine_operation_id": latch["operation_id"]}
            try:
                db.execute(
                    "INSERT INTO resource_writes(operation_id,request_digest,body_json,committed_at) VALUES(?,?,?,?)",
                    (operation_id, request_digest, body_json, int(now)),
                )
            except sqlite3.IntegrityError:
                db.rollback()
                return {"status": "REPLAY_REJECTED"}
            db.commit()
        return {"status": "COMMITTED"}

    def write_count(self) -> int:
        with self._connect() as db:
            return db.execute("SELECT COUNT(*) FROM resource_writes").fetchone()[0]

    def status(self):
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM quarantine_latch WHERE singleton=1"
            ).fetchone()
            if row is None:
                return {"active": False}
            return {"active": bool(row["active"]), "operation_id": row["operation_id"],
                    "reason": row["reason"], "created_at": row["created_at"],
                    "command_digest": row["command_digest"]}
