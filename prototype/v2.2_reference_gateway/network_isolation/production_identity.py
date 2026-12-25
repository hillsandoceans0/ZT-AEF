"""Production identity primitives for the ZT-AEF approval boundary.

This module deliberately separates:
* OIDC authentication (who authenticated, and with what assurance),
* administrator-controlled enrollment and revocation,
* protected per-approver signing keys (KMS/HSM),
* request-bound approval creation.

The Docker fixture registry remains a test-only path. This module does not turn
fixture identities into real people; production deployment must configure a
trusted OIDC issuer, phishing-resistant MFA claims, and a KMS/HSM key per approver.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Protocol

import jwt
from jwt import PyJWKClient


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


class IdentityBoundaryError(PermissionError):
    """Fail-closed identity, enrollment, or approval error."""


@dataclass(frozen=True)
class OIDCConfig:
    issuer: str
    audience: str
    jwks_url: str
    allowed_acr: frozenset[str]
    required_amr: frozenset[str] = frozenset({"webauthn"})
    required_amr_any: frozenset[str] = frozenset()
    expected_token_use: str | None = None
    max_auth_age_seconds: int = 300
    leeway_seconds: int = 30
    algorithms: tuple[str, ...] = ("RS256", "ES256")

    @classmethod
    def amazon_cognito(cls, *, region: str, user_pool_id: str, app_client_id: str,
                        max_auth_age_seconds: int = 300):
        """Build a strict Cognito User Pool ID-token policy.

        Cognito ACR level 3 is passkey-capable; AMR must independently show
        a platform (swk) or roaming (hwk) passkey. Password+OTP alone is not enough.
        """
        if not all(isinstance(v, str) and v for v in (region, user_pool_id, app_client_id)):
            raise ValueError("COGNITO_REGION_POOL_AND_APP_CLIENT_REQUIRED")
        issuer = f"https://cognito-idp.{region}.amazonaws.com/{user_pool_id}"
        return cls(
            issuer=issuer,
            audience=app_client_id,
            jwks_url=f"{issuer}/.well-known/jwks.json",
            allowed_acr=frozenset({"urn:cognito:loa:3"}),
            required_amr=frozenset(),
            required_amr_any=frozenset({"swk", "hwk"}),
            expected_token_use="id",
            max_auth_age_seconds=max_auth_age_seconds,
        )

    def __post_init__(self):
        if not self.issuer or not self.audience or not self.jwks_url:
            raise ValueError("OIDC_ISSUER_AUDIENCE_AND_JWKS_REQUIRED")
        if not self.allowed_acr or not (self.required_amr or self.required_amr_any):
            raise ValueError("PHISHING_RESISTANT_ASSURANCE_REQUIRED")
        if self.expected_token_use not in (None, "id", "access"):
            raise ValueError("INVALID_EXPECTED_TOKEN_USE")
        if self.max_auth_age_seconds <= 0 or self.leeway_seconds < 0:
            raise ValueError("INVALID_OIDC_TIME_POLICY")
        if not set(self.algorithms).issubset({"RS256", "ES256"}):
            raise ValueError("UNSAFE_OIDC_ALGORITHM_CONFIGURATION")


class OIDCVerifier:
    """Verifies signed OIDC ID/access tokens and requires recent strong auth."""

    def __init__(self, config: OIDCConfig, *, jwks_client=None, clock=time.time):
        self.config = config
        self.clock = clock
        self.jwks = jwks_client or PyJWKClient(config.jwks_url)

    def verify(self, token: str) -> dict[str, Any]:
        if not isinstance(token, str) or not token or len(token) > 16384:
            raise IdentityBoundaryError("MISSING_OR_OVERSIZED_OIDC_TOKEN")
        try:
            signing_key = self.jwks.get_signing_key_from_jwt(token).key
            claims = jwt.decode(
                token, signing_key, algorithms=list(self.config.algorithms),
                audience=self.config.audience, issuer=self.config.issuer,
                leeway=self.config.leeway_seconds,
                options={"require": ["iss", "aud", "sub", "iat", "exp", "auth_time", "jti"],
                         "verify_iat": False, "verify_exp": False, "verify_nbf": False},
            )
        except Exception as exc:
            raise IdentityBoundaryError("OIDC_TOKEN_INVALID") from exc

        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject or len(subject) > 512:
            raise IdentityBoundaryError("OIDC_SUBJECT_INVALID")
        if not isinstance(claims.get("jti"), str) or not claims["jti"] or len(claims["jti"]) > 512:
            raise IdentityBoundaryError("OIDC_TOKEN_ID_INVALID")
        if self.config.expected_token_use and claims.get("token_use") != self.config.expected_token_use:
            raise IdentityBoundaryError("OIDC_TOKEN_USE_INVALID")
        acr = claims.get("acr")
        if not isinstance(acr, str) or acr not in self.config.allowed_acr:
            raise IdentityBoundaryError("OIDC_ASSURANCE_LEVEL_INSUFFICIENT")
        amr = claims.get("amr")
        # Validate element types before set operations: malformed signed claims
        # must fail closed as an authorization error, never leak TypeError.
        if (not isinstance(amr, list)
                or any(not isinstance(method, str) or not method for method in amr)):
            raise IdentityBoundaryError("PHISHING_RESISTANT_AUTHENTICATION_REQUIRED")
        amr_values = set(amr)
        if not self.config.required_amr.issubset(amr_values):
            raise IdentityBoundaryError("PHISHING_RESISTANT_AUTHENTICATION_REQUIRED")
        if self.config.required_amr_any and not self.config.required_amr_any.intersection(amr_values):
            raise IdentityBoundaryError("PHISHING_RESISTANT_AUTHENTICATION_REQUIRED")

        now = int(self.clock())
        auth_time, issued_at = claims.get("auth_time"), claims.get("iat")
        if (isinstance(auth_time, bool) or not isinstance(auth_time, int)
                or isinstance(issued_at, bool) or not isinstance(issued_at, int)):
            raise IdentityBoundaryError("OIDC_AUTHENTICATION_TIME_INVALID")
        if auth_time > now + self.config.leeway_seconds:
            raise IdentityBoundaryError("OIDC_AUTH_TIME_IN_FUTURE")
        if now - auth_time > self.config.max_auth_age_seconds + self.config.leeway_seconds:
            raise IdentityBoundaryError("STEP_UP_AUTHENTICATION_TOO_OLD")
        expires_at = claims.get("exp")
        not_before = claims.get("nbf", 0)
        if (isinstance(expires_at, bool) or not isinstance(expires_at, int)
                or expires_at <= now - self.config.leeway_seconds):
            raise IdentityBoundaryError("OIDC_TOKEN_EXPIRED")
        if (isinstance(not_before, bool) or not isinstance(not_before, int)
                or not_before > now + self.config.leeway_seconds):
            raise IdentityBoundaryError("OIDC_TOKEN_NOT_YET_VALID")
        if issued_at > now + self.config.leeway_seconds:
            raise IdentityBoundaryError("OIDC_ISSUED_AT_IN_FUTURE")
        return claims


class DurableIdentityRegistry:
    """SQLite-backed enrollment, key binding, revocation, and hash-chained audit.

    SQLite is a durable single-node reference backend, not a distributed database.
    Production multi-node deployments should substitute a transactional shared store.
    """

    def __init__(self, database_path: str):
        self.database_path = str(database_path)
        Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=FULL;
                CREATE TABLE IF NOT EXISTS enrollments (
                    issuer TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    approver_id TEXT NOT NULL UNIQUE,
                    role TEXT NOT NULL CHECK(role IN ('APPROVER','BOARD')),
                    status TEXT NOT NULL CHECK(status IN ('ACTIVE','REVOKED')),
                    key_id TEXT NOT NULL UNIQUE,
                    kms_key_id TEXT NOT NULL UNIQUE,
                    public_key_b64 TEXT NOT NULL,
                    valid_from INTEGER NOT NULL,
                    valid_until INTEGER NOT NULL,
                    created_at INTEGER NOT NULL,
                    revoked_at INTEGER,
                    PRIMARY KEY (issuer, subject)
                );
                CREATE TABLE IF NOT EXISTS auth_token_uses (
                    issuer TEXT NOT NULL,
                    token_id TEXT NOT NULL,
                    request_digest TEXT NOT NULL,
                    used_at INTEGER NOT NULL,
                    PRIMARY KEY (issuer, token_id)
                );
                CREATE TABLE IF NOT EXISTS identity_audit (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    observed_at INTEGER NOT NULL,
                    event_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL UNIQUE
                );
            """)

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.database_path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            yield db
        finally:
            db.close()

    @staticmethod
    def _audit(db, event: Mapping[str, Any], now: int):
        previous = db.execute(
            "SELECT event_hash FROM identity_audit ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        previous_hash = previous["event_hash"] if previous else "0" * 64
        event_json = canonical(dict(event)).decode("utf-8")
        event_hash = hashlib.sha256(
            previous_hash.encode("ascii") + b"\\n" + event_json.encode("utf-8")
        ).hexdigest()
        db.execute(
            "INSERT INTO identity_audit(observed_at,event_json,previous_hash,event_hash) "
            "VALUES(?,?,?,?)", (now, event_json, previous_hash, event_hash)
        )

    def enroll(self, *, issuer: str, subject: str, approver_id: str, role: str,
               key_id: str, kms_key_id: str, public_key_b64: str,
               valid_from: int, valid_until: int, now: int | None = None,
               authorized_by: list[str] | None = None):
        now = int(time.time()) if now is None else int(now)
        if (authorized_by is not None and
                (not isinstance(authorized_by, list) or
                 any(not isinstance(actor, str) or not actor for actor in authorized_by))):
            raise IdentityBoundaryError("INVALID_ENROLLMENT_AUTHORIZERS")
        if (not all(isinstance(x, str) and x for x in
                    (issuer, subject, approver_id, key_id, kms_key_id, public_key_b64))
                or role not in {"APPROVER", "BOARD"}
                or not isinstance(valid_from, int) or not isinstance(valid_until, int)
                or not valid_from <= now < valid_until):
            raise IdentityBoundaryError("INVALID_ENROLLMENT_RECORD")
        try:
            raw_key = base64.b64decode(public_key_b64, validate=True)
        except Exception as exc:
            raise IdentityBoundaryError("INVALID_ENROLLMENT_PUBLIC_KEY") from exc
        if len(raw_key) != 32:
            raise IdentityBoundaryError("INVALID_ENROLLMENT_PUBLIC_KEY")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    "INSERT INTO enrollments VALUES(?,?,?,?,?,?,?,?,?,?,?,NULL)",
                    (issuer, subject, approver_id, role, "ACTIVE", key_id, kms_key_id,
                     public_key_b64, valid_from, valid_until, now)
                )
                self._audit(db, {"type": "IDENTITY_ENROLLED", "issuer": issuer,
                    "subject": subject, "approver_id": approver_id, "role": role,
                    "key_id": key_id, "kms_key_id": kms_key_id,
                    "authorized_by": authorized_by or []}, now)
                db.commit()
            except sqlite3.IntegrityError as exc:
                db.rollback()
                raise IdentityBoundaryError("IDENTITY_OR_KEY_ALREADY_ENROLLED") from exc

    def get_active(self, issuer: str, subject: str, *, now: int | None = None):
        now = int(time.time()) if now is None else int(now)
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM enrollments WHERE issuer=? AND subject=?",
                (issuer, subject)
            ).fetchone()
        if row is None:
            raise IdentityBoundaryError("IDENTITY_NOT_ENROLLED")
        if row["status"] != "ACTIVE":
            raise IdentityBoundaryError("IDENTITY_REVOKED")
        if not row["valid_from"] <= now < row["valid_until"]:
            raise IdentityBoundaryError("IDENTITY_ENROLLMENT_OUTSIDE_VALIDITY")
        return dict(row)

    def revoke(self, *, issuer: str, subject: str, actor: str,
               reason: str, now: int | None = None):
        now = int(time.time()) if now is None else int(now)
        if not actor or not reason:
            raise IdentityBoundaryError("REVOCATION_ACTOR_AND_REASON_REQUIRED")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT status,key_id FROM enrollments WHERE issuer=? AND subject=?",
                (issuer, subject)
            ).fetchone()
            if row is None:
                db.rollback()
                raise IdentityBoundaryError("IDENTITY_NOT_ENROLLED")
            if row["status"] == "REVOKED":
                db.rollback()
                raise IdentityBoundaryError("IDENTITY_ALREADY_REVOKED")
            db.execute(
                "UPDATE enrollments SET status='REVOKED',revoked_at=? "
                "WHERE issuer=? AND subject=?", (now, issuer, subject)
            )
            self._audit(db, {"type": "IDENTITY_REVOKED", "issuer": issuer,
                "subject": subject, "key_id": row["key_id"], "actor": actor,
                "reason": reason}, now)
            db.commit()

    def consume_auth_token(self, *, issuer: str, token_id: str,
                           request_digest: str, now: int):
        """Atomically enforce one approval use per OIDC token (jti)."""
        if not issuer or not token_id or not request_digest:
            raise IdentityBoundaryError("OIDC_TOKEN_REPLAY_BINDING_INCOMPLETE")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    "INSERT INTO auth_token_uses(issuer,token_id,request_digest,used_at) "
                    "VALUES(?,?,?,?)", (issuer, token_id, request_digest, now)
                )
                self._audit(db, {"type": "OIDC_APPROVAL_TOKEN_CONSUMED",
                    "issuer": issuer, "token_id": token_id,
                    "request_digest": request_digest}, now)
                db.commit()
            except sqlite3.IntegrityError as exc:
                db.rollback()
                raise IdentityBoundaryError("OIDC_TOKEN_REPLAYED") from exc

    def verify_audit_chain(self) -> bool:
        with self._connect() as db:
            rows = db.execute(
                "SELECT event_json,previous_hash,event_hash FROM identity_audit "
                "ORDER BY sequence"
            ).fetchall()
        previous = "0" * 64
        for row in rows:
            if row["previous_hash"] != previous:
                return False
            expected = hashlib.sha256(
                previous.encode("ascii") + b"\\n" + row["event_json"].encode("utf-8")
            ).hexdigest()
            if not hmac.compare_digest(expected, row["event_hash"]):
                return False
            previous = row["event_hash"]
        return True


class SigningKeyProvider(Protocol):
    def sign(self, kms_key_id: str, message: bytes) -> bytes: ...
    def public_key(self, kms_key_id: str) -> bytes: ...


class AwsKmsEd25519Provider:
    """AWS KMS Ed25519 adapter. Private key material never leaves KMS."""

    def __init__(self, kms_client):
        self.client = kms_client

    @classmethod
    def from_default_aws_credentials(cls, region_name: str | None = None):
        """Use the AWS SDK credential chain (prefer workload IAM roles)."""
        import boto3
        return cls(boto3.client("kms", region_name=region_name))

    def sign(self, kms_key_id: str, message: bytes) -> bytes:
        result = self.client.sign(KeyId=kms_key_id, Message=message,
                                  MessageType="RAW", SigningAlgorithm="ED25519_SHA_512")
        return result["Signature"]

    def public_key(self, kms_key_id: str) -> bytes:
        from cryptography.hazmat.primitives import serialization
        metadata = self.client.describe_key(KeyId=kms_key_id).get("KeyMetadata", {})
        result = self.client.get_public_key(KeyId=kms_key_id)
        if (metadata.get("KeySpec") != "ECC_NIST_EDWARDS25519"
                or metadata.get("KeyUsage") != "SIGN_VERIFY"
                or metadata.get("KeyState") != "Enabled"
                or "ED25519_SHA_512" not in metadata.get("SigningAlgorithms", [])
                or result.get("KeySpec") != "ECC_NIST_EDWARDS25519"
                or result.get("KeyUsage") != "SIGN_VERIFY"
                or "ED25519_SHA_512" not in result.get("SigningAlgorithms", [])):
            raise IdentityBoundaryError("KMS_KEY_MUST_BE_ENABLED_ED25519_SIGNING_KEY")
        key = serialization.load_der_public_key(result["PublicKey"])
        raw = key.public_bytes(serialization.Encoding.Raw,
                               serialization.PublicFormat.Raw)
        if len(raw) != 32:
            raise IdentityBoundaryError("KMS_PUBLIC_KEY_INVALID")
        return raw


class HumanApprovalService:
    """Creates request-bound signatures only after strong OIDC authentication."""

    def __init__(self, oidc: OIDCVerifier, registry: DurableIdentityRegistry,
                 signer: SigningKeyProvider, *, approval_ttl_seconds: int = 300):
        if not 1 <= approval_ttl_seconds <= 900:
            raise ValueError("APPROVAL_TTL_OUT_OF_RANGE")
        self.oidc, self.registry, self.signer = oidc, registry, signer
        self.approval_ttl_seconds = approval_ttl_seconds

    def approve(self, authorization: str, request: Mapping[str, Any], *,
                decision: str = "APPROVE", now: int | None = None):
        now = int(time.time()) if now is None else int(now)
        if not isinstance(authorization, str) or not authorization.startswith("Bearer "):
            raise IdentityBoundaryError("BEARER_TOKEN_REQUIRED")
        if decision not in {"APPROVE", "DENY"}:
            raise IdentityBoundaryError("INVALID_HUMAN_DECISION")
        if not isinstance(request, Mapping):
            raise IdentityBoundaryError("REQUEST_MUST_BE_OBJECT")
        claims = self.oidc.verify(authorization[7:])
        identity = self.registry.get_active(claims["iss"], claims["sub"], now=now)
        request_digest = hashlib.sha256(canonical(dict(request))).hexdigest()
        self.registry.consume_auth_token(
            issuer=claims["iss"], token_id=claims["jti"],
            request_digest=request_digest, now=now)
        payload = {
            "approver_id": identity["approver_id"],
            "key_id": identity["key_id"],
            "request_digest": request_digest,
            "decision": decision,
            "approved_at": now,
            "expires_at": now + self.approval_ttl_seconds,
            "identity_issuer": claims["iss"],
            "identity_subject": claims["sub"],
            "authentication_acr": claims["acr"],
            "authentication_amr": sorted(claims["amr"]),
        }
        enrolled_public = base64.b64decode(identity["public_key_b64"], validate=True)
        kms_public = self.signer.public_key(identity["kms_key_id"])
        if not hmac.compare_digest(enrolled_public, kms_public):
            raise IdentityBoundaryError("ENROLLED_KEY_DOES_NOT_MATCH_KMS_KEY")
        signature = self.signer.sign(identity["kms_key_id"], canonical(payload))
        return {**payload, "signature": base64.b64encode(signature).decode("ascii")}


def verify_human_approval(envelope: Mapping[str, Any], public_key: bytes) -> bool:
    """Verify a KMS-produced human approval using its enrolled Ed25519 public key."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not isinstance(envelope, Mapping):
        return False
    payload = {k: v for k, v in envelope.items() if k != "signature"}
    signature = envelope.get("signature")
    if not isinstance(signature, str) or not isinstance(public_key, bytes) or len(public_key) != 32:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            base64.b64decode(signature, validate=True), canonical(payload))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


class IdentityAdminService:
    """Governed enrollment/revocation control plane.

    The admin verifier must use a separate Cognito app client/audience from the
    human-approval client. Admin membership comes from the signed Cognito
    `cognito:groups` claim, managed only by the IdP administrator. BOARD
    enrollment requires two distinct identity administrators. No administrator
    may enroll their own subject.
    """

    def __init__(self, admin_oidc: OIDCVerifier, registry: DurableIdentityRegistry,
                 signer: SigningKeyProvider, *, admin_group: str = "ztaef-identity-admins"):
        if not isinstance(admin_group, str) or not admin_group.strip():
            raise ValueError("IDENTITY_ADMIN_GROUP_REQUIRED")
        self.oidc = admin_oidc
        self.registry = registry
        self.signer = signer
        self.admin_group = admin_group

    def _admin_claims(self, authorization: str) -> dict[str, Any]:
        if not isinstance(authorization, str) or not authorization.startswith("Bearer "):
            raise IdentityBoundaryError("ADMIN_BEARER_TOKEN_REQUIRED")
        claims = self.oidc.verify(authorization[7:])
        groups = claims.get("cognito:groups")
        if (not isinstance(groups, list)
                or any(not isinstance(group, str) for group in groups)
                or self.admin_group not in groups):
            raise IdentityBoundaryError("IDENTITY_ADMIN_GROUP_REQUIRED")
        return claims

    def enroll(self, *, authorizations: list[str], issuer: str, subject: str,
               approver_id: str, role: str, key_id: str, kms_key_id: str,
               valid_from: int, valid_until: int, now: int | None = None):
        now = int(time.time()) if now is None else int(now)
        required_admins = 2 if role == "BOARD" else 1 if role == "APPROVER" else 0
        if required_admins == 0 or not isinstance(authorizations, list) or len(authorizations) != required_admins:
            raise IdentityBoundaryError("INVALID_ENROLLMENT_ADMIN_QUORUM")
        if (not all(isinstance(value, str) and value.strip() for value in
                    (issuer, subject, approver_id, key_id, kms_key_id))
                or isinstance(valid_from, bool) or not isinstance(valid_from, int)
                or isinstance(valid_until, bool) or not isinstance(valid_until, int)
                or not valid_from <= now < valid_until):
            raise IdentityBoundaryError("INVALID_ENROLLMENT_RECORD")
        claims_list = [self._admin_claims(token) for token in authorizations]
        admin_subjects = {(c["iss"], c["sub"]) for c in claims_list}
        if len(admin_subjects) != required_admins:
            raise IdentityBoundaryError("DISTINCT_IDENTITY_ADMINS_REQUIRED")
        if (issuer, subject) in admin_subjects:
            raise IdentityBoundaryError("SELF_ENROLLMENT_FORBIDDEN")
        public_key = self.signer.public_key(kms_key_id)
        if not isinstance(public_key, bytes) or len(public_key) != 32:
            raise IdentityBoundaryError("KMS_PUBLIC_KEY_INVALID")
        public_key_b64 = base64.b64encode(public_key).decode("ascii")
        enrollment_digest = hashlib.sha256(canonical({
            "issuer": issuer, "subject": subject, "approver_id": approver_id,
            "role": role, "key_id": key_id, "kms_key_id": kms_key_id,
            "public_key_sha256": hashlib.sha256(public_key).hexdigest(),
            "valid_from": valid_from, "valid_until": valid_until,
        })).hexdigest()
        for claims in claims_list:
            self.registry.consume_auth_token(
                issuer=claims["iss"], token_id=claims["jti"],
                request_digest=enrollment_digest, now=now)
        self.registry.enroll(
            issuer=issuer, subject=subject, approver_id=approver_id, role=role,
            key_id=key_id, kms_key_id=kms_key_id, public_key_b64=public_key_b64,
            valid_from=valid_from, valid_until=valid_until, now=now,
            authorized_by=sorted(f"{c['iss']}|{c['sub']}" for c in claims_list))
        return {
            "approver_id": approver_id, "role": role, "key_id": key_id,
            "kms_key_id": kms_key_id, "public_key_sha256": hashlib.sha256(public_key).hexdigest(),
            "admin_approvers": sorted(f"{c['iss']}|{c['sub']}" for c in claims_list),
            "status": "ACTIVE",
        }

    def revoke(self, *, authorization: str, issuer: str, subject: str,
               reason: str, now: int | None = None):
        now = int(time.time()) if now is None else int(now)
        if (not all(isinstance(value, str) and value.strip()
                    for value in (issuer, subject, reason))):
            raise IdentityBoundaryError("REVOCATION_TARGET_AND_REASON_REQUIRED")
        claims = self._admin_claims(authorization)
        request_digest = hashlib.sha256(canonical({
            "action": "REVOKE", "target_issuer": issuer,
            "target_subject": subject, "reason": reason,
        })).hexdigest()
        self.registry.consume_auth_token(
            issuer=claims["iss"], token_id=claims["jti"],
            request_digest=request_digest, now=now)
        self.registry.revoke(
            issuer=issuer, subject=subject,
            actor=f"{claims['iss']}|{claims['sub']}", reason=reason, now=now)
        return {"issuer": issuer, "subject": subject, "status": "REVOKED"}
