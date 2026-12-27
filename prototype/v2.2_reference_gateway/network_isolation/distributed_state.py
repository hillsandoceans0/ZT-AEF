"""PostgreSQL-backed identity, approval, and resource-enforcement stores.

These implementations provide transactional cross-process coordination on a
shared PostgreSQL primary. For high availability, use a managed HA PostgreSQL
deployment with synchronous commit policy, backups, TLS verification, and
separate least-privilege service roles.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any, Mapping

import psycopg
from psycopg.rows import dict_row

from production_identity import IdentityBoundaryError, canonical
from discrepancy_monitor import Evidence, Finding, mac
from quarantine_signing import verify_quarantine_command
from runtime_attestation import HardwareAttestationError


def _connect(dsn):
    last_error = None
    for attempt in range(8):
        try:
            return psycopg.connect(dsn, row_factory=dict_row, connect_timeout=10)
        except psycopg.OperationalError as exc:
            last_error = exc
            if attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 5))
    raise last_error


def _append_audit(conn, stream: str, table: str, event: Mapping[str, Any], now: int):
    # The per-stream head row serializes appenders across service processes.
    conn.execute(
        "INSERT INTO ztaef_audit_heads(stream,sequence,event_hash) VALUES(%s,0,%s) ON CONFLICT(stream) DO NOTHING",
        (stream, "0" * 64),
    )
    head = conn.execute(
        "SELECT sequence,event_hash FROM ztaef_audit_heads WHERE stream=%s FOR UPDATE",
        (stream,),
    ).fetchone()
    event_json = canonical(dict(event)).decode("utf-8")
    event_hash = hashlib.sha256(
        head["event_hash"].encode("ascii") + b"\\n" + event_json.encode("utf-8")
    ).hexdigest()
    sequence = head["sequence"] + 1
    conn.execute(
        f"INSERT INTO {table}(sequence,observed_at,event_json,previous_hash,event_hash) VALUES(%s,%s,%s,%s,%s)",
        (sequence, now, event_json, head["event_hash"], event_hash),
    )
    conn.execute(
        "UPDATE ztaef_audit_heads SET sequence=%s,event_hash=%s WHERE stream=%s",
        (sequence, event_hash, stream),
    )


def _verify_audit(conn, table):
    rows = conn.execute(
        f"SELECT event_json,previous_hash,event_hash FROM {table} ORDER BY sequence"
    ).fetchall()
    previous = "0" * 64
    for row in rows:
        expected = hashlib.sha256(
            previous.encode("ascii") + b"\\n" + row["event_json"].encode("utf-8")
        ).hexdigest()
        if row["previous_hash"] != previous or not hmac.compare_digest(expected, row["event_hash"]):
            return False
        previous = row["event_hash"]
    return True


class PostgresIdentityRegistry:
    def __init__(self, dsn: str):
        self.dsn = dsn
        with _connect(dsn) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS ztaef_audit_heads(
                    stream TEXT PRIMARY KEY, sequence BIGINT NOT NULL, event_hash TEXT NOT NULL)
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS ztaef_enrollments(
                    issuer TEXT NOT NULL, subject TEXT NOT NULL,
                    approver_id TEXT NOT NULL UNIQUE,
                    role TEXT NOT NULL CHECK(role IN ('APPROVER','BOARD')),
                    status TEXT NOT NULL CHECK(status IN ('ACTIVE','REVOKED')),
                    key_id TEXT NOT NULL UNIQUE, kms_key_id TEXT NOT NULL UNIQUE,
                    public_key_b64 TEXT NOT NULL, valid_from BIGINT NOT NULL,
                    valid_until BIGINT NOT NULL, created_at BIGINT NOT NULL,
                    revoked_at BIGINT, PRIMARY KEY(issuer,subject))
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS ztaef_identity_key_history(
                    sequence BIGSERIAL PRIMARY KEY, issuer TEXT NOT NULL, subject TEXT NOT NULL,
                    old_key_id TEXT NOT NULL, old_kms_key_id TEXT NOT NULL,
                    old_public_key_b64 TEXT NOT NULL, old_valid_from BIGINT NOT NULL,
                    old_valid_until BIGINT NOT NULL, rotated_at BIGINT NOT NULL,
                    new_key_id TEXT NOT NULL)
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS ztaef_auth_token_uses(
                    issuer TEXT NOT NULL, token_id TEXT NOT NULL,
                    request_digest TEXT NOT NULL, used_at BIGINT NOT NULL,
                    PRIMARY KEY(issuer,token_id))
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS ztaef_identity_audit(
                    sequence BIGINT PRIMARY KEY, observed_at BIGINT NOT NULL,
                    event_json TEXT NOT NULL, previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL UNIQUE)
            """)

    def enroll(self, *, issuer, subject, approver_id, role, key_id, kms_key_id,
               public_key_b64, valid_from, valid_until, now=None, authorized_by=None):
        now = int(time.time()) if now is None else int(now)
        if (not all(isinstance(v, str) and v for v in
                    (issuer, subject, approver_id, key_id, kms_key_id, public_key_b64))
                or role not in {"APPROVER", "BOARD"}
                or type(valid_from) is not int or type(valid_until) is not int
                or not valid_from <= now < valid_until):
            raise IdentityBoundaryError("INVALID_ENROLLMENT_RECORD")
        try:
            raw = base64.b64decode(public_key_b64, validate=True)
        except Exception as exc:
            raise IdentityBoundaryError("INVALID_ENROLLMENT_PUBLIC_KEY") from exc
        if len(raw) != 32:
            raise IdentityBoundaryError("INVALID_ENROLLMENT_PUBLIC_KEY")
        try:
            with _connect(self.dsn) as conn:
                conn.execute(
                    """INSERT INTO ztaef_enrollments(
                        issuer,subject,approver_id,role,status,key_id,kms_key_id,
                        public_key_b64,valid_from,valid_until,created_at,revoked_at)
                        VALUES(%s,%s,%s,%s,'ACTIVE',%s,%s,%s,%s,%s,%s,NULL)""",
                    (issuer, subject, approver_id, role, key_id, kms_key_id,
                     public_key_b64, valid_from, valid_until, now),
                )
                _append_audit(conn, "identity", "ztaef_identity_audit", {
                    "type": "IDENTITY_ENROLLED", "issuer": issuer, "subject": subject,
                    "approver_id": approver_id, "role": role, "key_id": key_id,
                    "kms_key_id": kms_key_id, "authorized_by": authorized_by or [],
                }, now)
        except psycopg.errors.UniqueViolation as exc:
            raise IdentityBoundaryError("IDENTITY_OR_KEY_ALREADY_ENROLLED") from exc

    def get_active(self, issuer, subject, *, now=None):
        now = int(time.time()) if now is None else int(now)
        with _connect(self.dsn) as conn:
            row = conn.execute(
                "SELECT * FROM ztaef_enrollments WHERE issuer=%s AND subject=%s",
                (issuer, subject),
            ).fetchone()
        if row is None:
            raise IdentityBoundaryError("IDENTITY_NOT_ENROLLED")
        if row["status"] != "ACTIVE":
            raise IdentityBoundaryError("IDENTITY_REVOKED")
        if not row["valid_from"] <= now < row["valid_until"]:
            raise IdentityBoundaryError("IDENTITY_ENROLLMENT_OUTSIDE_VALIDITY")
        return dict(row)

    def revoke(self, *, issuer, subject, actor, reason, now=None):
        now = int(time.time()) if now is None else int(now)
        if not actor or not reason:
            raise IdentityBoundaryError("REVOCATION_ACTOR_AND_REASON_REQUIRED")
        with _connect(self.dsn) as conn:
            row = conn.execute(
                "SELECT status,key_id FROM ztaef_enrollments WHERE issuer=%s AND subject=%s FOR UPDATE",
                (issuer, subject),
            ).fetchone()
            if row is None:
                raise IdentityBoundaryError("IDENTITY_NOT_ENROLLED")
            if row["status"] == "REVOKED":
                raise IdentityBoundaryError("IDENTITY_ALREADY_REVOKED")
            conn.execute(
                "UPDATE ztaef_enrollments SET status='REVOKED',revoked_at=%s WHERE issuer=%s AND subject=%s",
                (now, issuer, subject),
            )
            _append_audit(conn, "identity", "ztaef_identity_audit", {
                "type": "IDENTITY_REVOKED", "issuer": issuer, "subject": subject,
                "key_id": row["key_id"], "actor": actor, "reason": reason,
            }, now)

    def rotate_key(self, *, issuer, subject, key_id, kms_key_id, public_key_b64,
                   valid_from, valid_until, now=None):
        now = int(time.time()) if now is None else int(now)
        try:
            raw = base64.b64decode(public_key_b64, validate=True)
        except Exception as exc:
            raise IdentityBoundaryError("INVALID_ROTATION_PUBLIC_KEY") from exc
        if (len(raw) != 32 or type(valid_from) is not int or type(valid_until) is not int
                or not valid_from <= now < valid_until or not key_id or not kms_key_id):
            raise IdentityBoundaryError("INVALID_KEY_ROTATION_RECORD")
        with _connect(self.dsn) as conn:
            row = conn.execute(
                "SELECT * FROM ztaef_enrollments WHERE issuer=%s AND subject=%s FOR UPDATE",
                (issuer, subject),
            ).fetchone()
            if row is None:
                raise IdentityBoundaryError("IDENTITY_NOT_ENROLLED")
            if row["status"] != "ACTIVE":
                raise IdentityBoundaryError("IDENTITY_REVOKED")
            if key_id == row["key_id"] or kms_key_id == row["kms_key_id"]:
                raise IdentityBoundaryError("KEY_ROTATION_REQUIRES_NEW_KEY_VERSION")
            conn.execute(
                """INSERT INTO ztaef_identity_key_history(
                    issuer,subject,old_key_id,old_kms_key_id,old_public_key_b64,
                    old_valid_from,old_valid_until,rotated_at,new_key_id)
                    VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                (issuer, subject, row["key_id"], row["kms_key_id"], row["public_key_b64"],
                 row["valid_from"], row["valid_until"], now, key_id),
            )
            conn.execute(
                """UPDATE ztaef_enrollments SET key_id=%s,kms_key_id=%s,
                    public_key_b64=%s,valid_from=%s,valid_until=%s
                    WHERE issuer=%s AND subject=%s""",
                (key_id, kms_key_id, public_key_b64, valid_from, valid_until, issuer, subject),
            )
            _append_audit(conn, "identity", "ztaef_identity_audit", {
                "type": "IDENTITY_KEY_ROTATED", "issuer": issuer, "subject": subject,
                "old_key_id": row["key_id"], "new_key_id": key_id,
                "new_kms_key_id": kms_key_id,
            }, now)

    def key_history(self, issuer, subject):
        with _connect(self.dsn) as conn:
            rows = conn.execute(
                """SELECT old_key_id,old_kms_key_id,old_public_key_b64,
                    old_valid_from,old_valid_until,rotated_at,new_key_id
                    FROM ztaef_identity_key_history WHERE issuer=%s AND subject=%s
                    ORDER BY sequence""", (issuer, subject),
            ).fetchall()
        return [dict(row) for row in rows]

    def consume_auth_token(self, *, issuer, token_id, request_digest, now):
        if not issuer or not token_id or not request_digest:
            raise IdentityBoundaryError("OIDC_TOKEN_REPLAY_BINDING_INCOMPLETE")
        with _connect(self.dsn) as conn:
            row = conn.execute(
                """INSERT INTO ztaef_auth_token_uses(issuer,token_id,request_digest,used_at)
                    VALUES(%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING token_id""",
                (issuer, token_id, request_digest, now),
            ).fetchone()
            if row is None:
                raise IdentityBoundaryError("OIDC_TOKEN_REPLAYED")
            _append_audit(conn, "identity", "ztaef_identity_audit", {
                "type": "OIDC_APPROVAL_TOKEN_CONSUMED", "issuer": issuer,
                "token_id": token_id, "request_digest": request_digest,
            }, now)

    def verify_audit_chain(self):
        with _connect(self.dsn) as conn:
            return _verify_audit(conn, "ztaef_identity_audit")


class PostgresHumanApprovalStore:
    def __init__(self, dsn: str):
        self.dsn = dsn
        with _connect(dsn) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS ztaef_human_approvals(
                    request_digest TEXT NOT NULL, approver_id TEXT NOT NULL,
                    envelope_json TEXT NOT NULL, created_at BIGINT NOT NULL,
                    consumed_at BIGINT, PRIMARY KEY(request_digest,approver_id))
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS ztaef_human_approval_audit(
                    sequence BIGINT PRIMARY KEY, observed_at BIGINT NOT NULL,
                    event_json TEXT NOT NULL, previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL UNIQUE)
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS ztaef_audit_heads(
                    stream TEXT PRIMARY KEY, sequence BIGINT NOT NULL, event_hash TEXT NOT NULL)
            """)

    def add(self, envelope: Mapping[str, Any], *, now=None):
        now = int(time.time()) if now is None else int(now)
        if not isinstance(envelope, Mapping):
            raise IdentityBoundaryError("APPROVAL_ENVELOPE_INVALID")
        payload = {k: v for k, v in envelope.items() if k != "signature"}
        digest, approver, signature = (
            payload.get("request_digest"), payload.get("approver_id"), envelope.get("signature")
        )
        if (not isinstance(digest, str) or len(digest) != 64
                or not isinstance(approver, str) or not approver
                or not isinstance(signature, str) or not signature):
            raise IdentityBoundaryError("APPROVAL_ENVELOPE_BINDING_INVALID")
        encoded = canonical(dict(envelope)).decode("utf-8")
        with _connect(self.dsn) as conn:
            conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))",
                         (digest + "|" + approver,))
            row = conn.execute(
                "SELECT envelope_json,consumed_at FROM ztaef_human_approvals WHERE request_digest=%s AND approver_id=%s FOR UPDATE",
                (digest, approver),
            ).fetchone()
            event_type, previous_hash = "HUMAN_APPROVAL_RECORDED", None
            if row is None:
                conn.execute(
                    "INSERT INTO ztaef_human_approvals VALUES(%s,%s,%s,%s,NULL)",
                    (digest, approver, encoded, now),
                )
            else:
                old = json.loads(row["envelope_json"])
                expiry = old.get("expires_at")
                expired = type(expiry) is int and expiry <= now
                if row["consumed_at"] is None and not expired:
                    raise IdentityBoundaryError("APPROVAL_ALREADY_RECORDED")
                previous_hash = hashlib.sha256(row["envelope_json"].encode()).hexdigest()
                conn.execute(
                    """UPDATE ztaef_human_approvals SET envelope_json=%s,created_at=%s,
                        consumed_at=NULL WHERE request_digest=%s AND approver_id=%s""",
                    (encoded, now, digest, approver),
                )
                event_type = "HUMAN_APPROVAL_REPLACED"
            _append_audit(conn, "human_approvals", "ztaef_human_approval_audit", {
                "type": event_type, "request_digest": digest, "approver_id": approver,
                "previous_envelope_sha256": previous_hash,
                "new_envelope_sha256": hashlib.sha256(encoded.encode()).hexdigest(),
            }, now)

    def pending(self, request_digest: str):
        if not isinstance(request_digest, str) or len(request_digest) != 64:
            raise IdentityBoundaryError("REQUEST_DIGEST_INVALID")
        with _connect(self.dsn) as conn:
            rows = conn.execute(
                """SELECT envelope_json FROM ztaef_human_approvals
                    WHERE request_digest=%s AND consumed_at IS NULL ORDER BY approver_id""",
                (request_digest,),
            ).fetchall()
        return [json.loads(row["envelope_json"]) for row in rows]

    def consume(self, request_digest: str, approver_ids: list[str], *, now=None):
        now = int(time.time()) if now is None else int(now)
        if (not isinstance(request_digest, str) or len(request_digest) != 64
                or not isinstance(approver_ids, list) or not approver_ids
                or any(not isinstance(v, str) or not v for v in approver_ids)
                or len(approver_ids) != len(set(approver_ids))):
            raise IdentityBoundaryError("APPROVAL_CONSUMPTION_BINDING_INVALID")
        with _connect(self.dsn) as conn:
            rows = conn.execute(
                """SELECT approver_id,consumed_at FROM ztaef_human_approvals
                    WHERE request_digest=%s AND approver_id = ANY(%s) FOR UPDATE""",
                (request_digest, approver_ids),
            ).fetchall()
            if len(rows) != len(approver_ids) or any(row["consumed_at"] is not None for row in rows):
                raise IdentityBoundaryError("APPROVAL_SET_MISSING_OR_ALREADY_CONSUMED")
            conn.execute(
                """UPDATE ztaef_human_approvals SET consumed_at=%s
                    WHERE request_digest=%s AND approver_id = ANY(%s) AND consumed_at IS NULL""",
                (now, request_digest, approver_ids),
            )
            _append_audit(conn, "human_approvals", "ztaef_human_approval_audit", {
                "type": "HUMAN_APPROVAL_SET_CONSUMED",
                "request_digest": request_digest, "approver_ids": sorted(approver_ids),
            }, now)

    def verify_audit_chain(self):
        with _connect(self.dsn) as conn:
            return _verify_audit(conn, "ztaef_human_approval_audit")


class PostgresResourceQuarantine:
    """PostgreSQL sink enforcing quarantine and operation replay in one transaction."""
    def __init__(self, dsn: str, control_public_key: bytes, max_command_age: int = 60):
        if len(control_public_key) != 32:
            raise ValueError("resource quarantine Ed25519 public key is required")
        self.dsn, self.control_public_key = dsn, control_public_key
        self.max_command_age = int(max_command_age)
        with _connect(dsn) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS ztaef_quarantine_latch(
                    singleton SMALLINT PRIMARY KEY CHECK(singleton=1),
                    active BOOLEAN NOT NULL, operation_id TEXT NOT NULL,
                    reason TEXT NOT NULL, created_at BIGINT NOT NULL,
                    command_digest TEXT NOT NULL)
            """)
            conn.execute("""
                INSERT INTO ztaef_quarantine_latch VALUES(1,FALSE,'','',0,'')
                ON CONFLICT(singleton) DO NOTHING
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS ztaef_resource_writes(
                    operation_id TEXT PRIMARY KEY, request_digest TEXT NOT NULL,
                    body_json TEXT NOT NULL, committed_at BIGINT NOT NULL)
            """)

    def apply(self, command: dict, now: int):
        if not isinstance(command, dict):
            raise ValueError("quarantine command must be an object")
        payload, signature = command.get("payload"), command.get("signature")
        if not isinstance(payload, dict) or not isinstance(signature, str):
            raise ValueError("malformed quarantine command")
        if any(key not in payload for key in ("operation_id", "reason", "issued_at")):
            raise ValueError("quarantine command missing required fields")
        if (not isinstance(payload["operation_id"], str) or not payload["operation_id"]
                or not isinstance(payload["reason"], str) or not payload["reason"]
                or type(payload["issued_at"]) is not int):
            raise ValueError("invalid quarantine command fields")
        if not verify_quarantine_command(self.control_public_key, payload, signature):
            raise PermissionError("quarantine command signature invalid")
        issued = payload["issued_at"]
        if issued > now or now - issued > self.max_command_age:
            raise PermissionError("quarantine command expired or from the future")
        digest = hashlib.sha256(canonical(payload)).hexdigest()
        with _connect(self.dsn) as conn:
            conn.execute(
                "SELECT singleton FROM ztaef_quarantine_latch WHERE singleton=1 FOR UPDATE"
            )
            conn.execute(
                """UPDATE ztaef_quarantine_latch SET active=TRUE,operation_id=%s,
                    reason=%s,created_at=%s,command_digest=%s WHERE singleton=1""",
                (payload["operation_id"], payload["reason"], issued, digest),
            )
        return self.status()

    def apply_write(self, operation_id: str, request_digest: str, body: dict, now: int):
        if not operation_id or not request_digest:
            raise ValueError("operation id and request digest are required")
        body_json = json.dumps(body, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=False, allow_nan=False)
        with _connect(self.dsn) as conn:
            latch = conn.execute(
                "SELECT active,operation_id,reason FROM ztaef_quarantine_latch WHERE singleton=1 FOR UPDATE"
            ).fetchone()
            if latch is not None and latch["active"]:
                return {"status": "QUARANTINED", "reason": latch["reason"],
                        "quarantine_operation_id": latch["operation_id"]}
            inserted = conn.execute(
                """INSERT INTO ztaef_resource_writes(operation_id,request_digest,body_json,committed_at)
                    VALUES(%s,%s,%s,%s) ON CONFLICT(operation_id) DO NOTHING RETURNING operation_id""",
                (operation_id, request_digest, body_json, int(now)),
            ).fetchone()
            if inserted is None:
                return {"status": "REPLAY_REJECTED"}
        return {"status": "COMMITTED"}

    def write_count(self):
        with _connect(self.dsn) as conn:
            return conn.execute("SELECT COUNT(*) AS n FROM ztaef_resource_writes").fetchone()["n"]

    def status(self):
        with _connect(self.dsn) as conn:
            row = conn.execute(
                "SELECT * FROM ztaef_quarantine_latch WHERE singleton=1"
            ).fetchone()
        if row is None or not row["active"]:
            return {"active": False}
        return {"active": True, "operation_id": row["operation_id"],
                "reason": row["reason"], "created_at": row["created_at"],
                "command_digest": row["command_digest"]}


class PostgresSequence:
    """Cross-process source counter allocated atomically by PostgreSQL."""
    def __init__(self, dsn: str, source: str):
        if not isinstance(source, str) or not source:
            raise ValueError("sequence source required")
        self.dsn, self.source = dsn, source
        with _connect(dsn) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS ztaef_source_sequences(
                    source TEXT PRIMARY KEY, value BIGINT NOT NULL CHECK(value >= 0))
            """)

    def next(self):
        with _connect(self.dsn) as conn:
            row = conn.execute("""
                INSERT INTO ztaef_source_sequences(source,value) VALUES(%s,1)
                ON CONFLICT(source) DO UPDATE
                    SET value=ztaef_source_sequences.value+1
                RETURNING value
            """, (self.source,)).fetchone()
            return int(row["value"])


class PostgresTelemetryAttestationVerifier:
    """Shared PostgreSQL challenge, request-rate, and accepted-sequence state."""
    def __init__(self, dsn, keys, *, max_age_seconds=30, challenge_ttl_seconds=30,
                 challenge_request_max_age_seconds=30, challenge_rate_limit=60,
                 challenge_rate_window_seconds=60):
        self.dsn, self.keys = dsn, dict(keys)
        self.max_age, self.ttl = int(max_age_seconds), int(challenge_ttl_seconds)
        self.request_max_age = int(challenge_request_max_age_seconds)
        self.rate_limit = int(challenge_rate_limit)
        self.rate_window = int(challenge_rate_window_seconds)
        if min(self.max_age, self.ttl, self.request_max_age,
               self.rate_limit, self.rate_window) < 1:
            raise ValueError("freshness, challenge and rate-limit settings must be positive")
        with _connect(dsn) as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS ztaef_telemetry_challenges(
                nonce TEXT PRIMARY KEY, source TEXT NOT NULL, operation_id TEXT NOT NULL,
                expires BIGINT NOT NULL, consumed BIGINT)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS ztaef_telemetry_sequences(
                source TEXT PRIMARY KEY, last BIGINT NOT NULL)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS ztaef_challenge_request_nonces(
                source TEXT NOT NULL, request_nonce TEXT NOT NULL, used_at BIGINT NOT NULL,
                PRIMARY KEY(source,request_nonce))""")
            conn.execute("""CREATE TABLE IF NOT EXISTS ztaef_challenge_rate(
                source TEXT NOT NULL, window_start BIGINT NOT NULL, request_count BIGINT NOT NULL,
                PRIMARY KEY(source,window_start))""")

    def _new_challenge(self, conn, source, operation_id, now):
        nonce = __import__("secrets").token_hex(32)
        conn.execute(
            "INSERT INTO ztaef_telemetry_challenges VALUES(%s,%s,%s,%s,NULL)",
            (nonce, source, operation_id, now + self.ttl),
        )
        return {"source": source, "operation_id": operation_id,
                "nonce": nonce, "expires_at": now + self.ttl}

    def issue_challenge(self, source, operation_id, now=None):
        if source not in self.keys or not isinstance(operation_id, str) or not operation_id:
            raise ValueError("unknown source or invalid operation_id")
        now = int(time.time()) if now is None else int(now)
        with _connect(self.dsn) as conn:
            return self._new_challenge(conn, source, operation_id, now)

    def issue_authenticated_challenge(self, envelope, now=None):
        now = int(time.time()) if now is None else int(now)
        if not isinstance(envelope, dict) or not isinstance(envelope.get("payload"), dict):
            raise ValueError("malformed challenge request")
        payload = envelope["payload"]
        if set(payload) != {"source","operation_id","issued_at","request_nonce"}:
            raise ValueError("challenge request fields invalid")
        source, operation_id = payload["source"], payload["operation_id"]
        issued_at, request_nonce = payload["issued_at"], payload["request_nonce"]
        if source not in self.keys:
            raise ValueError("unknown telemetry source")
        if (not isinstance(operation_id, str) or not operation_id
                or not isinstance(request_nonce, str) or not 16 <= len(request_nonce) <= 128
                or type(issued_at) is not int):
            raise ValueError("challenge request identifiers invalid")
        if issued_at > now or now - issued_at > self.request_max_age:
            raise ValueError("challenge request stale or future dated")
        try:
            signature = base64.b64decode(envelope.get("signature", ""), validate=True)
            self.keys[source].verify(signature, canonical(payload))
        except Exception as exc:
            raise ValueError("challenge request signature invalid") from exc
        window = now - (now % self.rate_window)
        with _connect(self.dsn) as conn:
            inserted = conn.execute(
                """INSERT INTO ztaef_challenge_request_nonces(source,request_nonce,used_at)
                    VALUES(%s,%s,%s) ON CONFLICT DO NOTHING RETURNING request_nonce""",
                (source, request_nonce, now),
            ).fetchone()
            if inserted is None:
                raise ValueError("challenge request replayed")
            row = conn.execute(
                """INSERT INTO ztaef_challenge_rate(source,window_start,request_count)
                    VALUES(%s,%s,1) ON CONFLICT(source,window_start)
                    DO UPDATE SET request_count=ztaef_challenge_rate.request_count+1
                    RETURNING request_count""",
                (source, window),
            ).fetchone()
            if row["request_count"] > self.rate_limit:
                raise ValueError("challenge request rate limit exceeded")
            return self._new_challenge(conn, source, operation_id, now)

    def verify_and_consume(self, envelope, now=None):
        now = int(time.time()) if now is None else int(now)
        if (not isinstance(envelope, dict) or not isinstance(envelope.get("payload"), dict)
                or not isinstance(envelope.get("signature"), str)):
            raise ValueError("malformed attestation")
        payload = envelope["payload"]
        fields = {"source","operation_id","request_digest","sequence_number","nonce","observed_at"}
        if set(payload) != fields:
            raise ValueError("attestation fields invalid")
        source = payload["source"]
        if source not in self.keys:
            raise ValueError("unknown telemetry source")
        if type(payload["sequence_number"]) is not int or payload["sequence_number"] < 1:
            raise ValueError("sequence number invalid")
        if (type(payload["observed_at"]) is not int or payload["observed_at"] > now
                or now - payload["observed_at"] > self.max_age):
            raise ValueError("stale or future telemetry")
        if any(not isinstance(payload[key], str) or not payload[key]
               for key in ("operation_id","request_digest","nonce")):
            raise ValueError("attestation identifiers invalid")
        try:
            signature = base64.b64decode(envelope["signature"], validate=True)
            self.keys[source].verify(signature, canonical(payload))
        except Exception as exc:
            raise ValueError("telemetry signature invalid") from exc
        with _connect(self.dsn) as conn:
            challenge = conn.execute(
                "SELECT * FROM ztaef_telemetry_challenges WHERE nonce=%s FOR UPDATE",
                (payload["nonce"],),
            ).fetchone()
            if (challenge is None or challenge["source"] != source
                    or challenge["operation_id"] != payload["operation_id"]):
                raise ValueError("unknown or mismatched telemetry challenge")
            if challenge["consumed"] is not None:
                raise ValueError("challenge already consumed")
            if now > challenge["expires"]:
                raise ValueError("challenge expired")
            updated = conn.execute(
                """INSERT INTO ztaef_telemetry_sequences(source,last)
                    VALUES(%s,%s) ON CONFLICT(source) DO UPDATE
                    SET last=EXCLUDED.last
                    WHERE ztaef_telemetry_sequences.last < EXCLUDED.last
                    RETURNING last""",
                (source, payload["sequence_number"]),
            ).fetchone()
            if updated is None:
                raise ValueError("sequence replay or rollback")
            conn.execute(
                "UPDATE ztaef_telemetry_challenges SET consumed=%s WHERE nonce=%s AND consumed IS NULL",
                (now, payload["nonce"]),
            )
        return {"accepted": True, **{key: payload[key] for key in
                ("source","operation_id","request_digest","sequence_number","observed_at")}}


class PostgresDurableMonitorStore:
    """PostgreSQL monitor correlation and outbox with row-level transaction locks."""
    def __init__(self, dsn, monitor, missing_timeout_seconds=10):
        if missing_timeout_seconds < 1:
            raise ValueError("missing timeout must be positive")
        self.dsn, self.monitor = dsn, monitor
        self.missing_timeout_seconds = int(missing_timeout_seconds)
        with _connect(dsn) as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS ztaef_monitor_operations(
                operation_id TEXT PRIMARY KEY, expected_digest TEXT NOT NULL,
                first_seen BIGINT NOT NULL, deadline BIGINT NOT NULL,
                state TEXT NOT NULL DEFAULT 'WAITING_FOR_EVIDENCE',
                finding_reason TEXT, finding_sources TEXT)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS ztaef_monitor_evidence(
                id BIGSERIAL PRIMARY KEY, operation_id TEXT NOT NULL
                    REFERENCES ztaef_monitor_operations(operation_id),
                source TEXT NOT NULL, event_json TEXT NOT NULL, received_at BIGINT NOT NULL)""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ztaef_monitor_evidence_operation ON ztaef_monitor_evidence(operation_id,id)")
            conn.execute("""CREATE TABLE IF NOT EXISTS ztaef_monitor_quarantine(
                operation_id TEXT PRIMARY KEY, reason TEXT NOT NULL,
                created_at BIGINT NOT NULL, cleared_at BIGINT)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS ztaef_monitor_containment_outbox(
                operation_id TEXT PRIMARY KEY, reason TEXT NOT NULL, created_at BIGINT NOT NULL,
                attempts BIGINT NOT NULL DEFAULT 0, last_attempt_at BIGINT,
                last_result TEXT, delivered_at BIGINT)""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ztaef_containment_pending ON ztaef_monitor_containment_outbox(delivered_at,created_at)")
            conn.execute("""CREATE TABLE IF NOT EXISTS ztaef_monitor_experience_outbox(
                operation_id TEXT PRIMARY KEY, event_json TEXT NOT NULL, created_at BIGINT NOT NULL,
                attempts BIGINT NOT NULL DEFAULT 0, last_attempt_at BIGINT,
                last_result TEXT, delivered_at BIGINT,
                next_attempt_at BIGINT NOT NULL DEFAULT 0, lease_owner TEXT,
                lease_until BIGINT, dead_lettered_at BIGINT, last_error TEXT)""")
            conn.execute("ALTER TABLE ztaef_monitor_experience_outbox ADD COLUMN IF NOT EXISTS next_attempt_at BIGINT NOT NULL DEFAULT 0")
            conn.execute("ALTER TABLE ztaef_monitor_experience_outbox ADD COLUMN IF NOT EXISTS lease_owner TEXT")
            conn.execute("ALTER TABLE ztaef_monitor_experience_outbox ADD COLUMN IF NOT EXISTS lease_until BIGINT")
            conn.execute("ALTER TABLE ztaef_monitor_experience_outbox ADD COLUMN IF NOT EXISTS dead_lettered_at BIGINT")
            conn.execute("ALTER TABLE ztaef_monitor_experience_outbox ADD COLUMN IF NOT EXISTS last_error TEXT")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ztaef_experience_pending_v2 ON ztaef_monitor_experience_outbox(delivered_at,dead_lettered_at,next_attempt_at,lease_until,created_at)")

    @staticmethod
    def _event_json(event):
        return json.dumps(event.__dict__, sort_keys=True, separators=(",", ":"))

    def _load_events(self, conn, operation_id):
        rows = conn.execute(
            "SELECT event_json FROM ztaef_monitor_evidence WHERE operation_id=%s ORDER BY id",
            (operation_id,),
        ).fetchall()
        return [Evidence(**json.loads(row["event_json"])) for row in rows]

    def _persist_finding(self, conn, operation_id, finding, now):
        sources_json = json.dumps(list(finding.sources))
        conn.execute(
            "UPDATE ztaef_monitor_operations SET state='DISCREPANCY',finding_reason=%s,finding_sources=%s WHERE operation_id=%s",
            (finding.reason, sources_json, operation_id),
        )
        conn.execute(
            """INSERT INTO ztaef_monitor_quarantine(operation_id,reason,created_at,cleared_at)
                VALUES(%s,%s,%s,NULL) ON CONFLICT(operation_id) DO UPDATE
                SET reason=EXCLUDED.reason,created_at=EXCLUDED.created_at,cleared_at=NULL""",
            (operation_id, finding.reason, now),
        )
        conn.execute(
            """INSERT INTO ztaef_monitor_containment_outbox(
                operation_id,reason,created_at,attempts,last_attempt_at,last_result,delivered_at)
                VALUES(%s,%s,%s,0,NULL,NULL,NULL)
                ON CONFLICT(operation_id) DO UPDATE SET
                attempts=CASE WHEN ztaef_monitor_containment_outbox.reason<>EXCLUDED.reason
                              THEN 0 ELSE ztaef_monitor_containment_outbox.attempts END,
                last_attempt_at=CASE WHEN ztaef_monitor_containment_outbox.reason<>EXCLUDED.reason
                              THEN NULL ELSE ztaef_monitor_containment_outbox.last_attempt_at END,
                last_result=CASE WHEN ztaef_monitor_containment_outbox.reason<>EXCLUDED.reason
                              THEN NULL ELSE ztaef_monitor_containment_outbox.last_result END,
                delivered_at=CASE WHEN ztaef_monitor_containment_outbox.reason<>EXCLUDED.reason
                              THEN NULL ELSE ztaef_monitor_containment_outbox.delivered_at END,
                reason=EXCLUDED.reason,created_at=EXCLUDED.created_at""",
            (operation_id, finding.reason, now),
        )

    def _validate(self, event, expected_digest, now):
        key = self.monitor.source_keys.get(event.source)
        if key is None or event.source not in self.monitor.REQUIRED:
            return "UNTRUSTED_OR_TAMPERED_EVIDENCE"
        if not __import__("hmac").compare_digest(mac(key, event.payload()), event.signature):
            return "UNTRUSTED_OR_TAMPERED_EVIDENCE"
        if event.observed_at > now or now - event.observed_at > self.monitor.max_age_seconds:
            return "STALE_OR_FUTURE_EVIDENCE"
        if event.request_digest != expected_digest:
            return "REQUEST_DIGEST_DISAGREEMENT"
        if (event.event_type,event.outcome) != self.monitor.REQUIRED[event.source]:
            return "UNEXPECTED_" + event.source.upper() + "_STATE"
        return None

    def ingest(self, event: Evidence, expected_digest: str, now=None):
        now = int(time.time()) if now is None else int(now)
        op = event.operation_id
        with _connect(self.dsn) as conn:
            conn.execute(
                """INSERT INTO ztaef_monitor_operations(operation_id,expected_digest,first_seen,deadline)
                    VALUES(%s,%s,%s,%s) ON CONFLICT(operation_id) DO NOTHING""",
                (op, expected_digest, now, now + self.missing_timeout_seconds),
            )
            row = conn.execute(
                "SELECT * FROM ztaef_monitor_operations WHERE operation_id=%s FOR UPDATE",
                (op,),
            ).fetchone()
            if row["expected_digest"] != expected_digest:
                prior = self._load_events(conn, op)
                conn.execute(
                    "INSERT INTO ztaef_monitor_evidence(operation_id,source,event_json,received_at) VALUES(%s,%s,%s,%s)",
                    (op, event.source, self._event_json(event), now),
                )
                finding = Finding(op, "EXPECTED_DIGEST_DISAGREEMENT",
                                  tuple(sorted({item.source for item in prior} | {event.source})))
                self._persist_finding(conn, op, finding, now)
                result = True
            else:
                conn.execute(
                    "INSERT INTO ztaef_monitor_evidence(operation_id,source,event_json,received_at) VALUES(%s,%s,%s,%s)",
                    (op, event.source, self._event_json(event), now),
                )
                rows = conn.execute(
                    "SELECT source FROM ztaef_monitor_evidence WHERE operation_id=%s ORDER BY id",
                    (op,),
                ).fetchall()
                sources = [item["source"] for item in rows]
                events = self._load_events(conn, op)
                invalid = self._validate(event, expected_digest, now)
                finding = None
                if invalid:
                    finding = Finding(op, invalid, tuple(sorted(set(sources))))
                elif len(sources) != len(set(sources)):
                    finding = Finding(op, "DUPLICATE_SOURCE_EVIDENCE", tuple(sorted(set(sources))))
                elif set(sources) == set(self.monitor.REQUIRED):
                    finding = self.monitor.evaluate(op, expected_digest, tuple(events), now)
                    if finding is None:
                        conn.execute(
                            "UPDATE ztaef_monitor_operations SET state='CONSISTENT',finding_reason=NULL,finding_sources=NULL WHERE operation_id=%s",
                            (op,),
                        )
                        resource_event = next(item for item in events if item.source == "resource")
                        conn.execute(
                            """INSERT INTO ztaef_monitor_experience_outbox
                               (operation_id,event_json,created_at,attempts,last_attempt_at,last_result,delivered_at)
                               VALUES(%s,%s,%s,0,NULL,NULL,NULL) ON CONFLICT(operation_id) DO NOTHING""",
                            (op,self._event_json(resource_event),now),
                        )
                if finding:
                    self._persist_finding(conn, op, finding, now)
                result = True
        return self.status(op)

    def sweep_timeouts(self, now=None):
        now = int(time.time()) if now is None else int(now)
        expired = []
        with _connect(self.dsn) as conn:
            rows = conn.execute(
                """SELECT operation_id FROM ztaef_monitor_operations
                    WHERE state='WAITING_FOR_EVIDENCE' AND deadline<=%s
                    FOR UPDATE SKIP LOCKED""", (now,),
            ).fetchall()
            for row in rows:
                op = row["operation_id"]
                events = self._load_events(conn, op)
                received = {event.source for event in events}
                missing = [source for source in self.monitor.REQUIRED if source not in received]
                reason = "MISSING_" + "_AND_".join(source.upper() for source in missing) + "_EVIDENCE"
                self._persist_finding(conn, op, Finding(op, reason, tuple(sorted(received))), now)
                expired.append(op)
        return expired

    def pending_containments(self):
        with _connect(self.dsn) as conn:
            rows = conn.execute(
                """SELECT operation_id,reason,attempts,last_result
                    FROM ztaef_monitor_containment_outbox WHERE delivered_at IS NULL
                    ORDER BY created_at,operation_id"""
            ).fetchall()
        return [dict(row) for row in rows]

    def record_containment_attempt(self, operation_id, result, now=None):
        now = int(time.time()) if now is None else int(now)
        with _connect(self.dsn) as conn:
            conn.execute(
                """UPDATE ztaef_monitor_containment_outbox SET attempts=attempts+1,
                    last_attempt_at=%s,last_result=%s,
                    delivered_at=CASE WHEN %s='APPLIED' THEN %s ELSE delivered_at END
                    WHERE operation_id=%s AND delivered_at IS NULL""",
                (now, result, result, now, operation_id),
            )
        return self.containment_status(operation_id)

    def containment_status(self, operation_id):
        with _connect(self.dsn) as conn:
            row = conn.execute(
                """SELECT operation_id,reason,attempts,last_attempt_at,last_result,delivered_at
                    FROM ztaef_monitor_containment_outbox WHERE operation_id=%s""",
                (operation_id,),
            ).fetchone()
        return dict(row) if row else None

    def pending_experience_validations(self):
        """Compatibility inspection API; excludes acknowledged and dead-lettered rows."""
        with _connect(self.dsn) as conn:
            rows=conn.execute(
                """SELECT operation_id,event_json,attempts,last_result,next_attempt_at,
                          lease_owner,lease_until
                   FROM ztaef_monitor_experience_outbox
                   WHERE delivered_at IS NULL AND dead_lettered_at IS NULL
                   ORDER BY created_at,operation_id""").fetchall()
        return [{**dict(row), "event": Evidence(**json.loads(row["event_json"]))} for row in rows]

    def claim_experience_validations(self, worker_id, now=None, lease_seconds=30,
                                     limit=100, max_attempts=10):
        """Claim due rows transactionally; SKIP LOCKED permits parallel workers."""
        if not isinstance(worker_id, str) or not worker_id.strip():
            raise ValueError("worker_id must be non-empty")
        if lease_seconds < 1 or limit < 1 or max_attempts < 1:
            raise ValueError("lease_seconds, limit and max_attempts must be positive")
        now = int(time.time()) if now is None else int(now)
        with _connect(self.dsn) as conn:
            conn.execute(
                """UPDATE ztaef_monitor_experience_outbox
                   SET dead_lettered_at=%s,lease_owner=NULL,lease_until=NULL,
                       last_error=COALESCE(last_error,'MAX_ATTEMPTS_EXCEEDED')
                   WHERE delivered_at IS NULL AND dead_lettered_at IS NULL
                     AND attempts>=%s AND next_attempt_at<=%s
                     AND (lease_until IS NULL OR lease_until<=%s)""",
                (now,max_attempts,now,now),
            )
            rows=conn.execute(
                """WITH candidates AS (
                     SELECT operation_id FROM ztaef_monitor_experience_outbox
                     WHERE delivered_at IS NULL AND dead_lettered_at IS NULL
                       AND attempts<%s AND next_attempt_at<=%s
                       AND (lease_until IS NULL OR lease_until<=%s)
                     ORDER BY created_at,operation_id
                     LIMIT %s FOR UPDATE SKIP LOCKED
                   )
                   UPDATE ztaef_monitor_experience_outbox AS outbox
                   SET lease_owner=%s,lease_until=%s
                   FROM candidates
                   WHERE outbox.operation_id=candidates.operation_id
                   RETURNING outbox.operation_id,outbox.event_json,outbox.attempts,
                             outbox.last_result,outbox.next_attempt_at,
                             outbox.lease_owner,outbox.lease_until""",
                (max_attempts,now,now,limit,worker_id,now+lease_seconds),
            ).fetchall()
        return [{**dict(row), "event": Evidence(**json.loads(row["event_json"]))} for row in rows]

    def record_experience_validation_attempt(self, operation_id, result, now=None,
                                             worker_id=None, max_attempts=10,
                                             max_backoff_seconds=3600):
        if max_attempts < 1 or max_backoff_seconds < 1:
            raise ValueError("max_attempts and max_backoff_seconds must be positive")
        now=int(time.time()) if now is None else int(now)
        with _connect(self.dsn) as conn:
            row=conn.execute(
                """SELECT attempts FROM ztaef_monitor_experience_outbox
                   WHERE operation_id=%s AND delivered_at IS NULL
                     AND dead_lettered_at IS NULL FOR UPDATE""",(operation_id,)
            ).fetchone()
            if row is None:
                return self.experience_validation_status(operation_id)
            attempts=int(row["attempts"])+1
            dead_lettered=now if result!="VALIDATED" and attempts>=max_attempts else None
            delay=min(max_backoff_seconds,2**max(0,attempts-1))
            next_attempt=now if result=="VALIDATED" else now+delay
            query="""UPDATE ztaef_monitor_experience_outbox SET attempts=%s,
                     last_attempt_at=%s,last_result=%s,
                     delivered_at=CASE WHEN %s='VALIDATED' THEN %s ELSE delivered_at END,
                     next_attempt_at=%s,dead_lettered_at=COALESCE(%s,dead_lettered_at),
                     last_error=%s,lease_owner=NULL,lease_until=NULL
                     WHERE operation_id=%s AND delivered_at IS NULL
                       AND dead_lettered_at IS NULL"""
            params=[attempts,now,result,result,now,next_attempt,dead_lettered,
                    None if result=="VALIDATED" else result,operation_id]
            if worker_id is not None:
                query += " AND lease_owner=%s AND lease_until>%s"
                params.extend((worker_id, now))
            else:
                query += " AND lease_owner IS NULL"
            conn.execute(query,tuple(params))
        return self.experience_validation_status(operation_id)

    def experience_validation_status(self, operation_id):
        with _connect(self.dsn) as conn:
            row=conn.execute(
                """SELECT operation_id,attempts,last_attempt_at,last_result,delivered_at,
                          next_attempt_at,lease_owner,lease_until,dead_lettered_at,last_error
                   FROM ztaef_monitor_experience_outbox WHERE operation_id=%s""",(operation_id,)
            ).fetchone()
        return dict(row) if row else None

    def latest_resource_evidence(self, operation_id):
        with _connect(self.dsn) as conn:
            row = conn.execute(
                "SELECT event_json FROM ztaef_monitor_evidence WHERE operation_id=%s "
                "AND source='resource' ORDER BY id DESC LIMIT 1", (operation_id,)
            ).fetchone()
        return Evidence(**json.loads(row["event_json"])) if row else None

    def status(self, operation_id):
        with _connect(self.dsn) as conn:
            op = conn.execute(
                "SELECT * FROM ztaef_monitor_operations WHERE operation_id=%s",
                (operation_id,),
            ).fetchone()
            if op is None:
                return {"operation_id": operation_id, "state": "NOT_FOUND"}
            sources = [row["source"] for row in conn.execute(
                "SELECT source FROM ztaef_monitor_evidence WHERE operation_id=%s ORDER BY id",
                (operation_id,),
            ).fetchall()]
            quarantined = conn.execute(
                "SELECT 1 FROM ztaef_monitor_quarantine WHERE operation_id=%s AND cleared_at IS NULL",
                (operation_id,),
            ).fetchone() is not None
            result = {"operation_id": operation_id, "state": op["state"],
                      "received_sources": sources, "deadline": op["deadline"],
                      "quarantined": quarantined}
            if op["finding_reason"]:
                result["reason"] = op["finding_reason"]
                result["sources"] = json.loads(op["finding_sources"] or "[]")
        return result


class PostgresRuntimeAttestationStore:
    """One-use hardware quote challenges and accepted sequence state."""
    def __init__(self, dsn, challenge_ttl_seconds=60):
        self.dsn, self.ttl = dsn, int(challenge_ttl_seconds)
        if self.ttl < 1:
            raise ValueError("runtime attestation challenge TTL must be positive")
        with _connect(dsn) as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS ztaef_runtime_challenges(
                nonce TEXT PRIMARY KEY, source TEXT NOT NULL, operation_id TEXT NOT NULL,
                expires BIGINT NOT NULL, consumed BIGINT)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS ztaef_runtime_sequences(
                source TEXT PRIMARY KEY, last BIGINT NOT NULL)""")

    def issue_challenge(self, source, operation_id, now):
        if not isinstance(source, str) or not source or not isinstance(operation_id, str) or not operation_id:
            raise HardwareAttestationError("RUNTIME_CHALLENGE_BINDING_INVALID")
        nonce = __import__("secrets").token_hex(32)
        with _connect(self.dsn) as conn:
            conn.execute(
                "INSERT INTO ztaef_runtime_challenges VALUES(%s,%s,%s,%s,NULL)",
                (nonce, source, operation_id, int(now) + self.ttl),
            )
        return {"source": source, "operation_id": operation_id,
                "nonce": nonce, "expires_at": int(now) + self.ttl}

    def consume_challenge(self, source, operation_id, nonce, sequence_number, now):
        if type(sequence_number) is not int or sequence_number < 1:
            raise HardwareAttestationError("RUNTIME_SEQUENCE_INVALID")
        with _connect(self.dsn) as conn:
            challenge = conn.execute(
                "SELECT * FROM ztaef_runtime_challenges WHERE nonce=%s FOR UPDATE",
                (nonce,),
            ).fetchone()
            if (challenge is None or challenge["source"] != source
                    or challenge["operation_id"] != operation_id):
                raise HardwareAttestationError("RUNTIME_CHALLENGE_UNKNOWN_OR_MISMATCHED")
            if challenge["consumed"] is not None:
                raise HardwareAttestationError("RUNTIME_CHALLENGE_ALREADY_CONSUMED")
            if int(now) > challenge["expires"]:
                raise HardwareAttestationError("RUNTIME_CHALLENGE_EXPIRED")
            updated = conn.execute(
                """INSERT INTO ztaef_runtime_sequences(source,last) VALUES(%s,%s)
                    ON CONFLICT(source) DO UPDATE SET last=EXCLUDED.last
                    WHERE ztaef_runtime_sequences.last < EXCLUDED.last
                    RETURNING last""",
                (source, sequence_number),
            ).fetchone()
            if updated is None:
                raise HardwareAttestationError("RUNTIME_SEQUENCE_REPLAY_OR_ROLLBACK")
            conn.execute(
                "UPDATE ztaef_runtime_challenges SET consumed=%s WHERE nonce=%s AND consumed IS NULL",
                (int(now), nonce),
            )
