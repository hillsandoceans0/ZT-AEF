"""Production approval authority backed by OIDC/KMS identity services."""
import base64
import hashlib
import hmac
import json
import os
import ssl
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from production_identity import AwsKmsEd25519Provider, canonical
from mtls_identity import require_peer_identity

IDENTITY_URL = os.environ.get("IDENTITY_SERVICE_URL", "http://identity_service:8094")
INTERNAL_TOKEN = os.environ["IDENTITY_INTERNAL_TOKEN"]
ISSUER_KMS_KEY_ID = os.environ["ISSUER_KMS_KEY_ID"]
RESOURCE_PUBLIC_KEY = base64.b64decode(os.environ["RESOURCE_ISSUER_PUBLIC_KEY"], validate=True)
POLICY_VERSION = os.environ.get("APPROVAL_POLICY_VERSION", "policy-dynamic-1")
RESOURCE_AUDIENCE = os.environ.get("RESOURCE_AUDIENCE", "demo-resource")
THRESHOLDS = {"LOW": (1, 0), "HIGH": (2, 1), "CRITICAL": (3, 2)}
KMS = AwsKmsEd25519Provider.from_default_aws_credentials(os.environ.get("AWS_REGION"))
IDENTITY_TLS = ssl.create_default_context(cafile=os.environ["IDENTITY_TLS_CA_FILE"])
IDENTITY_TLS.load_cert_chain(os.environ["IDENTITY_TLS_CLIENT_CERT_FILE"],
                             os.environ["IDENTITY_TLS_CLIENT_KEY_FILE"])
if not hmac.compare_digest(KMS.public_key(ISSUER_KMS_KEY_ID), RESOURCE_PUBLIC_KEY):
    raise RuntimeError("RESOURCE_ISSUER_PUBLIC_KEY_DOES_NOT_MATCH_KMS_KEY")

def identity_call(path, payload=None):
    data = None if payload is None else canonical(payload)
    headers = {"Authorization": "Bearer " + INTERNAL_TOKEN}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = Request(IDENTITY_URL + path, data=data, method="GET" if data is None else "POST",
                  headers=headers)
    with urlopen(req, timeout=5, context=IDENTITY_TLS) as response:
        return json.loads(response.read())

def issue_artifact(request, approver_ids, now):
    expires = request.get("expires_at", now + 120)
    if type(expires) is not int or expires <= now:
        raise PermissionError("REQUEST_EXPIRY_INVALID")
    payload = {
        "issuer": "ztaef-demo-approval-authority",
        "audience": request["audience"],
        "operation_id": request["operation_id"],
        "request_digest": hashlib.sha256(canonical(request)).hexdigest(),
        "policy_version": request["policy_version"],
        "approver_ids": list(approver_ids),
        "issued_at": now,
        "expires_at": min(expires, now + 120),
    }
    signature = KMS.sign(ISSUER_KMS_KEY_ID, canonical(payload))
    return {"payload": payload, "signature": base64.b64encode(signature).decode("ascii")}

def authorize(request):
    if not isinstance(request, dict):
        raise PermissionError("REQUEST_MUST_BE_OBJECT")
    if request.get("audience") != RESOURCE_AUDIENCE:
        raise PermissionError("AUDIENCE_MISMATCH")
    if request.get("policy_version") != POLICY_VERSION:
        raise PermissionError("POLICY_VERSION_MISMATCH")
    if not isinstance(request.get("operation_id"), str) or not request["operation_id"]:
        raise PermissionError("MISSING_OPERATION_ID")
    tier = request.get("impact_tier")
    if tier not in THRESHOLDS:
        raise PermissionError("UNKNOWN_IMPACT_TIER")
    digest = hashlib.sha256(canonical(request)).hexdigest()
    bundle = identity_call("/approvals/" + digest)
    if bundle.get("request_digest") != digest:
        raise PermissionError("APPROVAL_STORE_DIGEST_MISMATCH")
    envelopes = bundle.get("approvals")
    if not isinstance(envelopes, list):
        raise PermissionError("APPROVAL_SET_INVALID")
    now = int(time.time())
    verified = []
    for envelope in envelopes:
        result = identity_call("/verify-approval", {
            "approval": envelope, "request_digest": digest,
        })
        verified.append(result)
    ids = [item.get("approver_id") for item in verified]
    if any(not isinstance(item, str) or not item for item in ids) or len(ids) != len(set(ids)):
        raise PermissionError("DUPLICATE_OR_INVALID_APPROVER")
    minimum, board_minimum = THRESHOLDS[tier]
    board_count = sum(item.get("role") == "BOARD" for item in verified)
    if len(ids) < minimum:
        raise PermissionError("INSUFFICIENT_HUMAN_APPROVALS")
    if board_count < board_minimum:
        raise PermissionError("INSUFFICIENT_BOARD_APPROVALS")
    # Consume the complete verified set before issuing the resource capability.
    identity_call("/consume-approvals", {"request_digest": digest, "approver_ids": sorted(ids)})
    return issue_artifact(request, tuple(sorted(ids)), now)

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/authorize":
            self.send_error(404)
            return
        try:
            require_peer_identity(self, "gateway")
        except PermissionError as exc:
            self.send_json(403, {"error": str(exc)})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 1 or length > 65536:
                raise ValueError("INVALID_BODY_SIZE")
            request = json.loads(self.rfile.read(length))
            token = authorize(request)
            self.send_json(200, {"authorization": token, "approval_mode": "OIDC_KMS"})
        except HTTPError:
            self.send_json(403, {"error": "INDEPENDENT_HUMAN_APPROVALS_REQUIRED"})
        except (ValueError, TypeError, KeyError, PermissionError) as exc:
            self.send_json(403, {"error": str(exc)})
        except Exception:
            self.send_json(503, {"error": "PRODUCTION_APPROVAL_AUTHORITY_UNAVAILABLE"})

    def send_json(self, status, value):
        data = json.dumps(value, sort_keys=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass

if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", 8095), Handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(os.environ["AUTHORITY_TLS_CERT_FILE"],
                        os.environ["AUTHORITY_TLS_KEY_FILE"])
    tls.load_verify_locations(cafile=os.environ["AUTHORITY_TLS_CA_FILE"])
    tls.verify_mode = ssl.CERT_REQUIRED
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
