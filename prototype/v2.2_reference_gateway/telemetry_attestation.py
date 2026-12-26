"""Challenge-bound, replay-resistant telemetry attestation prototype.

Uses per-source Ed25519 keys, monitor-issued one-time nonces, and durable
monotonic sequence tracking. This proves possession of a source key and
freshness against the verifier's challenge/sequence state; it does not prove
that a compromised source reports truthful observations.
"""
from __future__ import annotations

import base64
import json
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def canonical(value: Mapping) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def sign_attested_event(
    private_key: Ed25519PrivateKey,
    *,
    source: str,
    operation_id: str,
    request_digest: str,
    sequence_number: int,
    nonce: str,
    observed_at: int,
) -> dict:
    """Create an attested event. Private keys belong only to their source."""
    payload = {
        "source": source,
        "operation_id": operation_id,
        "request_digest": request_digest,
        "sequence_number": int(sequence_number),
        "nonce": nonce,
        "observed_at": int(observed_at),
    }
    signature = private_key.sign(canonical(payload))
    return {
        "payload": payload,
        "signature": base64.b64encode(signature).decode("ascii"),
    }


class TelemetryAttestationVerifier:
    """Durably validates one-time challenges and monotonic source sequences."""

    def __init__(
        self,
        database_path: str,
        source_public_keys: Mapping[str, Ed25519PublicKey],
        *,
        max_age_seconds: int = 30,
        challenge_ttl_seconds: int = 30,
    ):
        if max_age_seconds < 1 or challenge_ttl_seconds < 1:
            raise ValueError("freshness and challenge TTL must be positive")
        self.database_path = str(database_path)
        self.source_public_keys = dict(source_public_keys)
        self.max_age_seconds = int(max_age_seconds)
        self.challenge_ttl_seconds = int(challenge_ttl_seconds)
        if self.database_path != ":memory:":
            Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self):
        db = sqlite3.connect(
            self.database_path, timeout=10, isolation_level=None
        )
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=10000")
        if self.database_path != ":memory:":
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
        return db

    def _initialize(self):
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS telemetry_challenges (
                    nonce TEXT PRIMARY KEY,
                    source TEXT NOT NULL,
                    operation_id TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    consumed_at INTEGER
                );
                CREATE TABLE IF NOT EXISTS telemetry_sequences (
                    source TEXT PRIMARY KEY,
                    last_sequence INTEGER NOT NULL
                );
            """)

    def issue_challenge(
        self, source: str, operation_id: str, now: int | None = None
    ) -> dict:
        if source not in self.source_public_keys:
            raise ValueError("unknown telemetry source")
        if not operation_id:
            raise ValueError("operation_id is required")
        now = int(time.time()) if now is None else int(now)
        nonce = secrets.token_hex(32)
        with self._connect() as db:
            db.execute(
                "INSERT INTO telemetry_challenges"
                "(nonce,source,operation_id,created_at,expires_at,consumed_at) "
                "VALUES(?,?,?,?,?,NULL)",
                (nonce, source, operation_id, now,
                 now + self.challenge_ttl_seconds),
            )
        return {
            "source": source,
            "operation_id": operation_id,
            "nonce": nonce,
            "issued_at": now,
            "expires_at": now + self.challenge_ttl_seconds,
        }

    def verify_and_consume(
        self, envelope: Mapping, now: int | None = None
    ) -> dict:
        now = int(time.time()) if now is None else int(now)
        if not isinstance(envelope, Mapping):
            raise ValueError("attested event must be an object")
        payload = envelope.get("payload")
        signature_text = envelope.get("signature")
        if not isinstance(payload, Mapping) or not isinstance(signature_text, str):
            raise ValueError("malformed attested event")
        required = {
            "source", "operation_id", "request_digest",
            "sequence_number", "nonce", "observed_at",
        }
        if set(payload) != required:
            raise ValueError("attested event fields are incomplete or unexpected")
        source = payload["source"]
        if not isinstance(source, str) or source not in self.source_public_keys:
            raise ValueError("unknown telemetry source")
        if not isinstance(payload["sequence_number"], int) or payload["sequence_number"] < 1:
            raise ValueError("sequence_number must be a positive integer")
        if not isinstance(payload["observed_at"], int):
            raise ValueError("observed_at must be an integer timestamp")
        if not isinstance(payload["nonce"], str) or not payload["nonce"]:
            raise ValueError("nonce is required")
        if not isinstance(payload["operation_id"], str) or not payload["operation_id"]:
            raise ValueError("operation_id is required")
        if not isinstance(payload["request_digest"], str) or not payload["request_digest"]:
            raise ValueError("request_digest is required")
        observed_at = payload["observed_at"]
        if observed_at > now or now - observed_at > self.max_age_seconds:
            raise ValueError("stale or future telemetry")
        try:
            signature = base64.b64decode(signature_text, validate=True)
            self.source_public_keys[source].verify(signature, canonical(payload))
        except (ValueError, InvalidSignature) as exc:
            raise ValueError("telemetry signature invalid") from exc

        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            challenge = db.execute(
                "SELECT * FROM telemetry_challenges WHERE nonce=?",
                (payload["nonce"],),
            ).fetchone()
            if (
                challenge is None
                or challenge["source"] != source
                or challenge["operation_id"] != payload["operation_id"]
            ):
                db.rollback()
                raise ValueError("unknown or mismatched telemetry challenge")
            if challenge["consumed_at"] is not None:
                db.rollback()
                raise ValueError("telemetry challenge already consumed")
            if now > challenge["expires_at"]:
                db.rollback()
                raise ValueError("telemetry challenge expired")

            previous = db.execute(
                "SELECT last_sequence FROM telemetry_sequences WHERE source=?",
                (source,),
            ).fetchone()
            if previous is not None and payload["sequence_number"] <= previous["last_sequence"]:
                db.rollback()
                raise ValueError("telemetry sequence replay or rollback")

            db.execute(
                "UPDATE telemetry_challenges SET consumed_at=? WHERE nonce=? "
                "AND consumed_at IS NULL",
                (now, payload["nonce"]),
            )
            db.execute(
                "INSERT INTO telemetry_sequences(source,last_sequence) VALUES(?,?) "
                "ON CONFLICT(source) DO UPDATE SET last_sequence=excluded.last_sequence",
                (source, payload["sequence_number"]),
            )
            db.commit()

        return {
            "accepted": True,
            "source": source,
            "operation_id": payload["operation_id"],
            "sequence_number": payload["sequence_number"],
            "observed_at": observed_at,
        }
