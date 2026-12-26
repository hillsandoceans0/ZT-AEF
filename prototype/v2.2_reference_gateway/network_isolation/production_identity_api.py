"""OIDC + AWS KMS identity/approval API for the production-trust Compose profile.

No fixture identities or private key material are loaded here. The service expects
a trusted OIDC provider, phishing-resistant claims, and KMS signing keys.
"""
import hmac
import json
import os
import ssl
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

from production_identity import (
    AwsKmsEd25519Provider, DurableIdentityRegistry, DurableHumanApprovalStore,
    OIDCConfig, OIDCVerifier, ProductionIdentityService,
)
from mtls_identity import require_peer_identity

def csv_env(name, default):
    return frozenset(item.strip() for item in os.environ.get(name, default).split(",") if item.strip())

def oidc(prefix):
    issuer = os.environ[prefix + "_OIDC_ISSUER"]
    audience = os.environ[prefix + "_OIDC_AUDIENCE"]
    jwks_url = os.environ[prefix + "_OIDC_JWKS_URL"]
    config = OIDCConfig(
        issuer=issuer, audience=audience, jwks_url=jwks_url,
        allowed_acr=csv_env(prefix + "_OIDC_ALLOWED_ACR", "urn:ztaef:loa:phishing-resistant"),
        required_amr=csv_env(prefix + "_OIDC_REQUIRED_AMR", "webauthn"),
        expected_token_use=os.environ.get(prefix + "_OIDC_TOKEN_USE", "id"),
        max_auth_age_seconds=int(os.environ.get(prefix + "_OIDC_MAX_AUTH_AGE_SECONDS", "300")),
    )
    return OIDCVerifier(config)

if os.environ.get("IDENTITY_STORAGE_BACKEND", "sqlite").lower() == "postgres":
    from distributed_state import PostgresIdentityRegistry, PostgresHumanApprovalStore
    database_url = os.environ["IDENTITY_DATABASE_URL"]
    REGISTRY = PostgresIdentityRegistry(database_url)
    APPROVALS = PostgresHumanApprovalStore(database_url)
else:
    REGISTRY = DurableIdentityRegistry(os.environ.get("IDENTITY_DB_PATH", "/data/identity.sqlite3"))
    APPROVALS = DurableHumanApprovalStore(os.environ.get("APPROVAL_DB_PATH", "/data/approvals.sqlite3"))
KMS = AwsKmsEd25519Provider.from_default_aws_credentials(os.environ.get("AWS_REGION"))
SERVICE = ProductionIdentityService(
    oidc("HUMAN"), oidc("ADMIN"), REGISTRY, KMS, APPROVALS,
    admin_group=os.environ.get("IDENTITY_ADMIN_GROUP", "ztaef-identity-admins"),
)
INTERNAL_TOKEN = os.environ["IDENTITY_INTERNAL_TOKEN"]
if len(INTERNAL_TOKEN) < 32:
    raise RuntimeError("IDENTITY_INTERNAL_TOKEN must contain at least 32 characters")

def internal_authorized(handler):
    value = handler.headers.get("Authorization", "")
    return value.startswith("Bearer ") and hmac.compare_digest(value[7:], INTERNAL_TOKEN)

class Handler(BaseHTTPRequestHandler):
    def read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length < 1 or length > 65536:
            raise ValueError("INVALID_BODY_SIZE")
        value = json.loads(self.rfile.read(length))
        if not isinstance(value, dict):
            raise ValueError("JSON_OBJECT_REQUIRED")
        return value

    def send_json(self, status, value):
        data = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/health":
            self.send_json(200, {"status": "ok"})
            return
        if self.path.startswith("/approvals/"):
            try:
                require_peer_identity(self, "authority")
            except PermissionError as exc:
                self.send_json(403, {"error": str(exc)})
                return
            if not internal_authorized(self):
                self.send_json(401, {"error": "INTERNAL_AUTH_REQUIRED"})
                return
            digest = unquote(self.path[len("/approvals/"):])
            try:
                self.send_json(200, {"request_digest": digest,
                                     "approvals": APPROVALS.pending(digest)})
            except PermissionError as exc:
                self.send_json(400, {"error": str(exc)})
            return
        self.send_error(404)

    def do_POST(self):
        try:
            body = self.read_json()
            if self.path == "/approve":
                require_peer_identity(self, "approval-portal")
                envelope = SERVICE.approve(
                    self.headers.get("Authorization", ""), body.get("request"),
                    decision=body.get("decision", "APPROVE"),
                )
                self.send_json(201, {"approval": envelope})
                return
            if self.path == "/enroll":
                require_peer_identity(self, "identity-admin-portal")
                auths = [self.headers.get("Authorization", "")]
                second = self.headers.get("X-Second-Admin-Authorization")
                if second:
                    auths.append(second)
                result = SERVICE.enroll(
                    authorizations=auths, issuer=body.get("issuer"),
                    subject=body.get("subject"), approver_id=body.get("approver_id"),
                    role=body.get("role"), key_id=body.get("key_id"),
                    kms_key_id=body.get("kms_key_id"), valid_from=body.get("valid_from"),
                    valid_until=body.get("valid_until"),
                )
                self.send_json(201, result)
                return
            if self.path == "/rotate-key":
                require_peer_identity(self, "identity-admin-portal")
                auths = [self.headers.get("Authorization", "")]
                second = self.headers.get("X-Second-Admin-Authorization")
                if second:
                    auths.append(second)
                result = SERVICE.rotate_key(
                    authorizations=auths, issuer=body.get("issuer"),
                    subject=body.get("subject"), key_id=body.get("key_id"),
                    kms_key_id=body.get("kms_key_id"),
                    valid_from=body.get("valid_from"), valid_until=body.get("valid_until"),
                )
                self.send_json(200, result)
                return
            if self.path == "/revoke":
                require_peer_identity(self, "identity-admin-portal")
                result = SERVICE.revoke(
                    authorization=self.headers.get("Authorization", ""),
                    issuer=body.get("issuer"), subject=body.get("subject"),
                    reason=body.get("reason"),
                )
                self.send_json(200, result)
                return
            if self.path == "/verify-approval":
                require_peer_identity(self, "authority")
                if not internal_authorized(self):
                    self.send_json(401, {"error": "INTERNAL_AUTH_REQUIRED"})
                    return
                result = SERVICE.verify_approval(
                    body.get("approval"), body.get("request_digest")
                )
                self.send_json(200, result)
                return
            if self.path == "/consume-approvals":
                require_peer_identity(self, "authority")
                if not internal_authorized(self):
                    self.send_json(401, {"error": "INTERNAL_AUTH_REQUIRED"})
                    return
                APPROVALS.consume(body.get("request_digest"), body.get("approver_ids"))
                self.send_json(200, {"consumed": True})
                return
            self.send_error(404)
        except (PermissionError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
            self.send_json(403, {"error": str(exc)})
        except Exception:
            self.send_json(503, {"error": "IDENTITY_OR_KMS_SERVICE_UNAVAILABLE"})

    def log_message(self, *_):
        pass

if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", 8094), Handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(os.environ["IDENTITY_TLS_CERT_FILE"],
                        os.environ["IDENTITY_TLS_KEY_FILE"])
    tls.load_verify_locations(cafile=os.environ["IDENTITY_TLS_CA_FILE"])
    tls.verify_mode = ssl.CERT_REQUIRED
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
