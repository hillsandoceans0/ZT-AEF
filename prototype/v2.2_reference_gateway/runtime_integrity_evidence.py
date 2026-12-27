"""Verify independently signed runtime-integrity decisions before metacognitive use.

A valid signature is necessary but not sufficient: every accepted envelope must
also pass a durable, atomic replay guard. If replay state is unavailable, evidence
verification fails closed.
"""
from __future__ import annotations

import base64
from contextlib import closing
import hashlib
import json
import sqlite3
import time
from typing import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


class RuntimeIntegrityEvidenceError(PermissionError):
    pass


class SQLiteRuntimeIntegrityReplayGuard:
    """Durable single-host replay guard using SQLite's serialized write lock.

    Use a persistent local volume with restrictive filesystem permissions.
    For multi-host deployments, replace this with a shared transactional store.
    """
    def __init__(self, database_path: str, *, timeout: float = 5.0):
        if not isinstance(database_path, str) or not database_path:
            raise ValueError("RUNTIME_INTEGRITY_REPLAY_STORE_PATH_REQUIRED")
        self.database_path = database_path
        self.timeout = timeout
        try:
            with closing(self._connect()) as conn:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=FULL")
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS ztaef_runtime_integrity_highwater (
                        verifier_id TEXT NOT NULL,
                        agent_id TEXT NOT NULL,
                        last_sequence INTEGER NOT NULL CHECK(last_sequence > 0),
                        last_event_id TEXT NOT NULL,
                        last_evidence_digest TEXT NOT NULL,
                        updated_at INTEGER NOT NULL,
                        PRIMARY KEY(verifier_id, agent_id)
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS ztaef_runtime_integrity_events (
                        verifier_id TEXT NOT NULL,
                        agent_id TEXT NOT NULL,
                        event_id TEXT NOT NULL,
                        sequence_number INTEGER NOT NULL,
                        evidence_digest TEXT NOT NULL,
                        accepted_at INTEGER NOT NULL,
                        PRIMARY KEY(verifier_id, agent_id, event_id),
                        UNIQUE(verifier_id, agent_id, sequence_number)
                    )
                """)
        except Exception as exc:
            raise RuntimeIntegrityEvidenceError(
                "RUNTIME_INTEGRITY_REPLAY_STORE_UNAVAILABLE"
            ) from exc

    def _connect(self):
        conn = sqlite3.connect(
            self.database_path, timeout=self.timeout, isolation_level=None
        )
        conn.execute(f"PRAGMA busy_timeout={int(self.timeout * 1000)}")
        conn.execute("PRAGMA synchronous=FULL")
        return conn

    def consume(self, *, verifier_id: str, agent_id: str, event_id: str,
                sequence_number: int, evidence_digest: str, now: int) -> None:
        """Atomically accept a strictly increasing sequence exactly once."""
        try:
            with closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                current = conn.execute(
                    """SELECT last_sequence FROM ztaef_runtime_integrity_highwater
                       WHERE verifier_id=? AND agent_id=?""",
                    (verifier_id, agent_id),
                ).fetchone()
                if current is not None and sequence_number <= current[0]:
                    raise RuntimeIntegrityEvidenceError(
                        "RUNTIME_INTEGRITY_REPLAY_OR_SEQUENCE_ROLLBACK"
                    )
                conn.execute(
                    """INSERT INTO ztaef_runtime_integrity_events
                       (verifier_id,agent_id,event_id,sequence_number,evidence_digest,accepted_at)
                       VALUES(?,?,?,?,?,?)""",
                    (verifier_id, agent_id, event_id, sequence_number,
                     evidence_digest, now),
                )
                conn.execute(
                    """INSERT INTO ztaef_runtime_integrity_highwater
                       (verifier_id,agent_id,last_sequence,last_event_id,
                        last_evidence_digest,updated_at)
                       VALUES(?,?,?,?,?,?)
                       ON CONFLICT(verifier_id,agent_id) DO UPDATE SET
                         last_sequence=excluded.last_sequence,
                         last_event_id=excluded.last_event_id,
                         last_evidence_digest=excluded.last_evidence_digest,
                         updated_at=excluded.updated_at""",
                    (verifier_id, agent_id, sequence_number, event_id,
                     evidence_digest, now),
                )
                conn.commit()
        except RuntimeIntegrityEvidenceError:
            raise
        except Exception as exc:
            raise RuntimeIntegrityEvidenceError(
                "RUNTIME_INTEGRITY_REPLAY_STORE_UNAVAILABLE"
            ) from exc


class PostgresRuntimeIntegrityReplayGuard:
    """Shared transactional replay guard for multi-process/multi-host deployments."""
    def __init__(self, dsn: str):
        if not isinstance(dsn, str) or not dsn:
            raise ValueError("RUNTIME_INTEGRITY_REPLAY_DATABASE_REQUIRED")
        self.dsn = dsn
        try:
            import psycopg
            with psycopg.connect(dsn) as conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS ztaef_runtime_integrity_highwater (
                        verifier_id TEXT NOT NULL,
                        agent_id TEXT NOT NULL,
                        last_sequence BIGINT NOT NULL CHECK(last_sequence > 0),
                        last_event_id TEXT NOT NULL,
                        last_evidence_digest TEXT NOT NULL,
                        updated_at BIGINT NOT NULL,
                        PRIMARY KEY(verifier_id, agent_id)
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS ztaef_runtime_integrity_events (
                        verifier_id TEXT NOT NULL,
                        agent_id TEXT NOT NULL,
                        event_id TEXT NOT NULL,
                        sequence_number BIGINT NOT NULL,
                        evidence_digest TEXT NOT NULL,
                        accepted_at BIGINT NOT NULL,
                        PRIMARY KEY(verifier_id, agent_id, event_id),
                        UNIQUE(verifier_id, agent_id, sequence_number)
                    )
                """)
        except Exception as exc:
            raise RuntimeIntegrityEvidenceError(
                "RUNTIME_INTEGRITY_REPLAY_STORE_UNAVAILABLE"
            ) from exc

    def consume(self, *, verifier_id: str, agent_id: str, event_id: str,
                sequence_number: int, evidence_digest: str, now: int) -> None:
        try:
            import psycopg
            with psycopg.connect(self.dsn) as conn:
                # Serialize even the first insert for a verifier/agent pair.
                lock_key = verifier_id + "|" + agent_id
                conn.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                    (lock_key,),
                )
                current = conn.execute(
                    """SELECT last_sequence FROM ztaef_runtime_integrity_highwater
                       WHERE verifier_id=%s AND agent_id=%s FOR UPDATE""",
                    (verifier_id, agent_id),
                ).fetchone()
                if current is not None and sequence_number <= current[0]:
                    raise RuntimeIntegrityEvidenceError(
                        "RUNTIME_INTEGRITY_REPLAY_OR_SEQUENCE_ROLLBACK"
                    )
                conn.execute(
                    """INSERT INTO ztaef_runtime_integrity_events
                       (verifier_id,agent_id,event_id,sequence_number,evidence_digest,accepted_at)
                       VALUES(%s,%s,%s,%s,%s,%s)""",
                    (verifier_id, agent_id, event_id, sequence_number,
                     evidence_digest, now),
                )
                conn.execute(
                    """INSERT INTO ztaef_runtime_integrity_highwater
                       (verifier_id,agent_id,last_sequence,last_event_id,
                        last_evidence_digest,updated_at)
                       VALUES(%s,%s,%s,%s,%s,%s)
                       ON CONFLICT(verifier_id,agent_id) DO UPDATE SET
                         last_sequence=excluded.last_sequence,
                         last_event_id=excluded.last_event_id,
                         last_evidence_digest=excluded.last_evidence_digest,
                         updated_at=excluded.updated_at""",
                    (verifier_id, agent_id, sequence_number, event_id,
                     evidence_digest, now),
                )
        except RuntimeIntegrityEvidenceError:
            raise
        except Exception as exc:
            raise RuntimeIntegrityEvidenceError(
                "RUNTIME_INTEGRITY_REPLAY_STORE_UNAVAILABLE"
            ) from exc


class RuntimeIntegrityEvidenceVerifier:
    REQUIRED = {
        "agent_id", "verifier_id", "event_id", "observed_at", "sequence_number",
        "integrity_state", "measurement_digest", "hardware_root_id",
        "attestation_key_fingerprint",
    }

    def __init__(self, trusted_verifier_keys: Mapping[str, bytes], *,
                 expected_agent_id: str, replay_guard: SQLiteRuntimeIntegrityReplayGuard,
                 max_age_seconds: int = 60, clock=time.time):
        if (not trusted_verifier_keys or not expected_agent_id
                or type(max_age_seconds) is not int or max_age_seconds < 1
                or replay_guard is None or not callable(getattr(replay_guard, "consume", None))):
            raise ValueError("RUNTIME_INTEGRITY_TRUST_POLICY_INVALID")
        self.keys = {}
        for verifier_id, raw_key in trusted_verifier_keys.items():
            if not isinstance(verifier_id, str) or not verifier_id:
                raise ValueError("RUNTIME_INTEGRITY_VERIFIER_ID_INVALID")
            if not isinstance(raw_key, bytes) or len(raw_key) != 32:
                raise ValueError("RUNTIME_INTEGRITY_PUBLIC_KEY_INVALID")
            self.keys[verifier_id] = Ed25519PublicKey.from_public_bytes(raw_key)
        self.expected_agent_id = expected_agent_id
        self.replay_guard = replay_guard
        self.max_age_seconds = max_age_seconds
        self.clock = clock

    def verify(self, envelope: Mapping, *, now: int | None = None) -> dict:
        now = int(self.clock()) if now is None else int(now)
        if not isinstance(envelope, Mapping) or set(envelope) != {"payload", "signature"}:
            raise RuntimeIntegrityEvidenceError("RUNTIME_INTEGRITY_ENVELOPE_INVALID")
        payload, signature_b64 = envelope["payload"], envelope["signature"]
        if not isinstance(payload, Mapping) or set(payload) != self.REQUIRED:
            raise RuntimeIntegrityEvidenceError("RUNTIME_INTEGRITY_PAYLOAD_INVALID")
        verifier_id = payload.get("verifier_id")
        key = self.keys.get(verifier_id) if isinstance(verifier_id, str) else None
        if key is None:
            raise RuntimeIntegrityEvidenceError("RUNTIME_INTEGRITY_VERIFIER_UNTRUSTED")
        if payload.get("agent_id") != self.expected_agent_id:
            raise RuntimeIntegrityEvidenceError("RUNTIME_INTEGRITY_AGENT_MISMATCH")
        if (not isinstance(payload.get("event_id"), str) or not payload["event_id"]
                or type(payload.get("observed_at")) is not int
                or type(payload.get("sequence_number")) is not int
                or payload["sequence_number"] < 1
                or not isinstance(payload.get("measurement_digest"), str)
                or not payload["measurement_digest"]
                or not isinstance(payload.get("hardware_root_id"), str)
                or not payload["hardware_root_id"]
                or not isinstance(payload.get("attestation_key_fingerprint"), str)
                or not payload["attestation_key_fingerprint"]
                or payload.get("integrity_state") not in {"HEALTHY", "COMPROMISED", "UNKNOWN"}):
            raise RuntimeIntegrityEvidenceError("RUNTIME_INTEGRITY_PAYLOAD_INVALID")
        if payload["observed_at"] > now or now - payload["observed_at"] > self.max_age_seconds:
            raise RuntimeIntegrityEvidenceError("RUNTIME_INTEGRITY_EVIDENCE_STALE")
        if not isinstance(signature_b64, str) or not signature_b64:
            raise RuntimeIntegrityEvidenceError("RUNTIME_INTEGRITY_SIGNATURE_MISSING")
        try:
            signature = base64.b64decode(signature_b64, validate=True)
            key.verify(signature, canonical(dict(payload)))
        except (ValueError, InvalidSignature) as exc:
            raise RuntimeIntegrityEvidenceError("RUNTIME_INTEGRITY_SIGNATURE_INVALID") from exc
        digest = hashlib.sha256(canonical(dict(payload))).hexdigest()
        # Consume only after all cryptographic and policy checks pass. A replay
        # or unavailable store raises and is never converted into verified data.
        self.replay_guard.consume(
            verifier_id=verifier_id, agent_id=self.expected_agent_id,
            event_id=payload["event_id"], sequence_number=payload["sequence_number"],
            evidence_digest=digest, now=now,
        )
        return {
            "verified": True,
            "compromised": payload["integrity_state"] == "COMPROMISED",
            "integrity_state": payload["integrity_state"],
            "event_id": payload["event_id"],
            "observed_at": payload["observed_at"],
            "sequence_number": payload["sequence_number"],
            "measurement_digest": payload["measurement_digest"],
            "hardware_root_id": payload["hardware_root_id"],
            "attestation_key_fingerprint": payload["attestation_key_fingerprint"],
            "evidence_digest": digest,
            "verifier_id": verifier_id,
        }
