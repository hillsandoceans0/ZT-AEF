"""Independent experience validator and authenticated self-model API.

Only the mTLS-authenticated monitor may submit experience evidence. The service
requires a fully reconciled three-source operation, signs a canonical envelope
with a dedicated KMS Ed25519 key, and persists it through PostgresSelfModelStore.
The agent may submit self-reports and read its own records, but cannot mint
validated experience or alter validator provenance.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import ssl
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

from mtls_identity import require_peer_identity
from postgres_self_model_store import ExperienceVerifier, PostgresSelfModelStore
from production_identity import AwsKmsEd25519Provider, canonical

AGENT_ID = os.environ["ZT_AEF_AGENT_ID"]
VALIDATOR_ID = os.environ["EXPERIENCE_VALIDATOR_ID"]
KMS_KEY_ID = os.environ["EXPERIENCE_VALIDATOR_KMS_KEY_ID"]
APPROVAL_ISSUER_KMS_KEY_ID = os.environ["ISSUER_KMS_KEY_ID"]
if KMS_KEY_ID == APPROVAL_ISSUER_KMS_KEY_ID:
    raise RuntimeError("EXPERIENCE_VALIDATOR_REQUIRES_DISTINCT_KMS_KEY")
DB = os.environ["SELF_MODEL_DATABASE_URL"]
KMS = AwsKmsEd25519Provider.from_default_aws_credentials(os.environ.get("AWS_REGION"))
PUBLIC_KEY = KMS.public_key(KMS_KEY_ID)
STORE = PostgresSelfModelStore(
    DB, ExperienceVerifier({VALIDATOR_ID: PUBLIC_KEY},
                           max_age_seconds=int(os.environ.get("EXPERIENCE_MAX_AGE_SECONDS", "300")))
)


def signed_experience(body: dict, *, now: int) -> dict:
    required = {"agent_id", "operation_id", "request_digest", "outcome",
                "observed_at", "evidence_digest", "monitor_state", "sources"}
    if set(body) != required:
        raise ValueError("EXPERIENCE_VALIDATION_FIELDS_INVALID")
    if body["agent_id"] != AGENT_ID:
        raise PermissionError("EXPERIENCE_AGENT_BINDING_MISMATCH")
    if body["monitor_state"] != "CONSISTENT":
        raise PermissionError("MONITOR_RECONCILIATION_NOT_CONSISTENT")
    if not isinstance(body["sources"], list) or set(body["sources"]) != {
            "agent", "pep", "resource"} or len(body["sources"]) != 3:
        raise PermissionError("THREE_INDEPENDENT_SOURCES_REQUIRED")
    if body["outcome"] not in ExperienceVerifier.OUTCOMES:
        raise ValueError("EXPERIENCE_OUTCOME_INVALID")
    for field in ("request_digest", "evidence_digest"):
        if not isinstance(body[field], str) or not re.fullmatch(r"[0-9a-f]{64}", body[field]):
            raise ValueError("EXPERIENCE_DIGEST_INVALID")
    evidence_body = {key: body[key] for key in required if key != "evidence_digest"}
    expected_evidence_digest = hashlib.sha256(json.dumps(evidence_body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if not __import__("hmac").compare_digest(body["evidence_digest"], expected_evidence_digest):
        raise ValueError("EXPERIENCE_EVIDENCE_DIGEST_MISMATCH")
    for field in ("operation_id",):
        if not isinstance(body[field], str) or not body[field]:
            raise ValueError("EXPERIENCE_OPERATION_ID_INVALID")
    if type(body["observed_at"]) is not int or body["observed_at"] > now:
        raise ValueError("EXPERIENCE_TIMESTAMP_INVALID")
    payload = {
        "event_id": str(uuid.uuid5(uuid.NAMESPACE_URL, "ztaef:" + AGENT_ID + ":" + body["operation_id"] + ":" + body["request_digest"])),
        "agent_id": AGENT_ID,
        "operation_id": body["operation_id"],
        "request_digest": body["request_digest"],
        "outcome": body["outcome"],
        "observed_at": body["observed_at"],
        "validator_id": VALIDATOR_ID,
        "evidence_digest": body["evidence_digest"],
    }
    signature = base64.b64encode(KMS.sign(KMS_KEY_ID, canonical(payload))).decode("ascii")
    return {**payload, "signature": signature}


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

    def do_POST(self):
        try:
            if self.path == "/experience/validate":
                require_peer_identity(self, "monitor")
                envelope = signed_experience(self.read_json(), now=int(time.time()))
                try:
                    event_id = STORE.record_experience(envelope, now=int(time.time()))
                except Exception as exc:
                    # The unique agent/operation/digest/validator constraint makes
                    # monitor retries idempotent. Return the already stored event.
                    existing = next((item for item in STORE.get_experience(AGENT_ID, 1000)
                                     if item["operation_id"] == envelope["operation_id"]
                                     and item["request_digest"] == envelope["request_digest"]
                                     and item["validator_id"] == VALIDATOR_ID), None)
                    if existing is None:
                        raise
                    event_id = existing["event_id"]
                self.send_json(200, {"event_id": event_id, "status": "VALIDATED"})
                return
            if self.path == "/self-model/snapshot":
                require_peer_identity(self, "agent")
                body = self.read_json()
                if set(body) != {"snapshot", "expected_revision"}:
                    raise ValueError("SELF_MODEL_WRITE_FIELDS_INVALID")
                if not isinstance(body["snapshot"], dict):
                    raise ValueError("SELF_MODEL_SNAPSHOT_REQUIRED")
                result = STORE.record_snapshot(
                    AGENT_ID, body["snapshot"],
                    expected_revision=body["expected_revision"], now=int(time.time()))
                self.send_json(201, result)
                return
            self.send_error(404)
        except PermissionError as exc:
            self.send_json(403, {"error": str(exc)})
        except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
            self.send_json(400, {"error": str(exc)})
        except Exception:
            self.send_json(503, {"error": "SELF_MODEL_SERVICE_UNAVAILABLE"})

    def do_GET(self):
        try:
            require_peer_identity(self, "agent")
            if self.path == "/self-model/current":
                self.send_json(200, {"self_model": STORE.get_current(AGENT_ID)})
                return
            if self.path == "/self-model/history":
                self.send_json(200, {"history": STORE.get_history(AGENT_ID)})
                return
            if self.path == "/experience":
                self.send_json(200, {"experiences": STORE.get_experience(
                    AGENT_ID, int(os.environ.get("EXPERIENCE_READ_LIMIT", "100")))})
                return
            self.send_error(404)
        except PermissionError as exc:
            self.send_json(403, {"error": str(exc)})
        except Exception:
            self.send_json(503, {"error": "SELF_MODEL_SERVICE_UNAVAILABLE"})

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", 8096), Handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(os.environ["SELF_MODEL_TLS_CERT_FILE"],
                        os.environ["SELF_MODEL_TLS_KEY_FILE"])
    tls.load_verify_locations(cafile=os.environ["SELF_MODEL_TLS_CA_FILE"])
    tls.verify_mode = ssl.CERT_REQUIRED
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
