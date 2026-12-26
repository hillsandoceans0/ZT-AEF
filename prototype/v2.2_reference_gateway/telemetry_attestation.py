"""Challenge-bound Ed25519 telemetry with durable replay protection.

Challenge requests are authenticated with the source's Ed25519 identity. A durable
SQLite counter is provided for source sequence numbers; callers must mount its
database on a persistent, source-exclusive volume.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def load_private_key(value):
    raw = base64.b64decode(value, validate=True)
    if len(raw) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(raw)


def load_public_key(value):
    raw = base64.b64decode(value, validate=True)
    if len(raw) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def sign_attested_event(key, *, source, operation_id, request_digest,
                        sequence_number, nonce, observed_at):
    payload = {
        "source": source, "operation_id": operation_id,
        "request_digest": request_digest, "sequence_number": int(sequence_number),
        "nonce": nonce, "observed_at": int(observed_at),
    }
    return {"payload": payload,
            "signature": base64.b64encode(key.sign(canonical(payload))).decode("ascii")}


def challenge_request_payload(*, source, operation_id, issued_at, request_nonce):
    return {"source": source, "operation_id": operation_id,
            "issued_at": int(issued_at), "request_nonce": request_nonce}


def sign_challenge_request(key, *, source, operation_id, issued_at=None, request_nonce=None):
    issued_at = int(time.time()) if issued_at is None else int(issued_at)
    request_nonce = secrets.token_hex(24) if request_nonce is None else request_nonce
    payload = challenge_request_payload(source=source, operation_id=operation_id,
                                         issued_at=issued_at, request_nonce=request_nonce)
    return {"payload": payload,
            "signature": base64.b64encode(key.sign(canonical(payload))).decode("ascii")}


class DurableSequence:
    """Atomic persistent per-source counter. Never falls back to a process clock."""
    def __init__(self, path, source):
        if not isinstance(source, str) or not source:
            raise ValueError("sequence source required")
        self.path, self.source = str(path), source
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        db = self._connect()
        try:
            db.execute("""CREATE TABLE IF NOT EXISTS source_sequences (
                source TEXT PRIMARY KEY, value INTEGER NOT NULL CHECK(value >= 0))""")
        finally:
            db.close()

    def _connect(self):
        # Do not switch journal mode on each connection: concurrent constructors
        # can contend on that PRAGMA before SQLite's busy handler is effective.
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.execute("PRAGMA busy_timeout=30000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def next(self):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO source_sequences(source,value) VALUES(?,0)",
                       (self.source,))
            db.execute("UPDATE source_sequences SET value=value+1 WHERE source=?",
                       (self.source,))
            value = db.execute("SELECT value FROM source_sequences WHERE source=?",
                               (self.source,)).fetchone()[0]
            db.commit()
            return int(value)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()


class TelemetryAttestationVerifier:
    def __init__(self, path, keys, *, max_age_seconds=30, challenge_ttl_seconds=30,
                 challenge_request_max_age_seconds=30, challenge_rate_limit=60,
                 challenge_rate_window_seconds=60):
        if min(max_age_seconds, challenge_ttl_seconds,
               challenge_request_max_age_seconds, challenge_rate_limit,
               challenge_rate_window_seconds) < 1:
            raise ValueError("freshness, challenge and rate-limit settings must be positive")
        self.path = str(path)
        self.keys = dict(keys)
        self.max_age = int(max_age_seconds)
        self.ttl = int(challenge_ttl_seconds)
        self.request_max_age = int(challenge_request_max_age_seconds)
        self.rate_limit = int(challenge_rate_limit)
        self.rate_window = int(challenge_rate_window_seconds)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self.db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS challenges(
                    nonce TEXT PRIMARY KEY, source TEXT NOT NULL, op TEXT NOT NULL,
                    expires INTEGER NOT NULL, consumed INTEGER);
                CREATE TABLE IF NOT EXISTS sequences(
                    source TEXT PRIMARY KEY, last INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS challenge_request_nonces(
                    source TEXT NOT NULL, request_nonce TEXT NOT NULL,
                    used_at INTEGER NOT NULL, PRIMARY KEY(source,request_nonce));
                CREATE TABLE IF NOT EXISTS challenge_rate(
                    source TEXT NOT NULL, window_start INTEGER NOT NULL,
                    request_count INTEGER NOT NULL,
                    PRIMARY KEY(source,window_start));
            """)

    def db(self):
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=30000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def _new_challenge(self, db, source, operation_id, now):
        nonce = secrets.token_hex(32)
        db.execute("INSERT INTO challenges VALUES(?,?,?,?,NULL)",
                   (nonce, source, operation_id, now + self.ttl))
        return {"source": source, "operation_id": operation_id,
                "nonce": nonce, "expires_at": now + self.ttl}

    def issue_challenge(self, source, operation_id, now=None):
        """Test/helper API. Production HTTP intake must call authenticated variant."""
        if source not in self.keys:
            raise ValueError("unknown telemetry source")
        if not isinstance(operation_id, str) or not operation_id:
            raise ValueError("operation_id required")
        now = int(time.time()) if now is None else int(now)
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            result = self._new_challenge(db, source, operation_id, now)
            db.commit()
            return result

    def issue_authenticated_challenge(self, envelope, now=None):
        now = int(time.time()) if now is None else int(now)
        if not isinstance(envelope, dict) or not isinstance(envelope.get("payload"), dict):
            raise ValueError("malformed challenge request")
        payload = envelope["payload"]
        if set(payload) != {"source", "operation_id", "issued_at", "request_nonce"}:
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
        except (ValueError, InvalidSignature, TypeError) as exc:
            raise ValueError("challenge request signature invalid") from exc

        window = now - (now % self.rate_window)
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("INSERT INTO challenge_request_nonces VALUES(?,?,?)",
                           (source, request_nonce, now))
            except sqlite3.IntegrityError as exc:
                db.rollback()
                raise ValueError("challenge request replayed") from exc
            db.execute("""INSERT INTO challenge_rate VALUES(?,?,1)
                ON CONFLICT(source,window_start)
                DO UPDATE SET request_count=request_count+1""", (source, window))
            count = db.execute(
                "SELECT request_count FROM challenge_rate WHERE source=? AND window_start=?",
                (source, window)).fetchone()["request_count"]
            if count > self.rate_limit:
                db.rollback()
                raise ValueError("challenge request rate limit exceeded")
            result = self._new_challenge(db, source, operation_id, now)
            db.commit()
            return result

    def verify_and_consume(self, envelope, now=None):
        now = int(time.time()) if now is None else int(now)
        if (not isinstance(envelope, dict) or not isinstance(envelope.get("payload"), dict)
                or not isinstance(envelope.get("signature"), str)):
            raise ValueError("malformed attestation")
        payload = envelope["payload"]
        fields = {"source", "operation_id", "request_digest", "sequence_number",
                  "nonce", "observed_at"}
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
        if any(not isinstance(payload[k], str) or not payload[k]
               for k in ("operation_id", "request_digest", "nonce")):
            raise ValueError("attestation identifiers invalid")
        try:
            signature = base64.b64decode(envelope["signature"], validate=True)
            self.keys[source].verify(signature, canonical(payload))
        except (ValueError, InvalidSignature) as exc:
            raise ValueError("telemetry signature invalid") from exc
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            challenge = db.execute("SELECT * FROM challenges WHERE nonce=?",
                                   (payload["nonce"],)).fetchone()
            if (challenge is None or challenge["source"] != source
                    or challenge["op"] != payload["operation_id"]):
                db.rollback()
                raise ValueError("unknown or mismatched telemetry challenge")
            if challenge["consumed"] is not None:
                db.rollback()
                raise ValueError("challenge already consumed")
            if now > challenge["expires"]:
                db.rollback()
                raise ValueError("challenge expired")
            previous = db.execute("SELECT last FROM sequences WHERE source=?",
                                   (source,)).fetchone()
            if previous and payload["sequence_number"] <= previous["last"]:
                db.rollback()
                raise ValueError("sequence replay or rollback")
            db.execute("UPDATE challenges SET consumed=? WHERE nonce=? AND consumed IS NULL",
                       (now, payload["nonce"]))
            db.execute("""INSERT INTO sequences VALUES(?,?)
                ON CONFLICT(source) DO UPDATE SET last=excluded.last""",
                       (source, payload["sequence_number"]))
            db.commit()
        return {"accepted": True, **{k: payload[k] for k in
                ("source", "operation_id", "request_digest", "sequence_number", "observed_at")}}


def sequence_for_source(source, default_path):
    """Select a durable local or shared PostgreSQL counter from deployment config."""
    if os.environ.get("TELEMETRY_SEQUENCE_BACKEND", "sqlite").lower() == "postgres":
        from distributed_state import PostgresSequence
        return PostgresSequence(os.environ["TELEMETRY_DATABASE_URL"], source)
    return DurableSequence(default_path, source)
