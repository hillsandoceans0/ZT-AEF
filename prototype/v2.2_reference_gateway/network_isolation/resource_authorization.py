import hashlib, hmac, json, time
from typing import Any, Mapping

def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()

def request_digest(body: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical(body)).hexdigest()

class AuthorizationError(ValueError):
    pass

def verify_resource_authorization(artifact, body, key: bytes, *, now=None,
                                 expected_audience="demo-resource",
                                 expected_issuer="ztaef-demo-approval-authority"):
    if not isinstance(artifact, Mapping):
        raise AuthorizationError("authorization artifact must be an object")
    payload, signature = artifact.get("payload"), artifact.get("signature")
    if not isinstance(payload, Mapping) or not isinstance(signature, str):
        raise AuthorizationError("malformed authorization artifact")
    expected = hmac.new(key, canonical(payload), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise AuthorizationError("invalid authorization signature")
    if payload.get("issuer") != expected_issuer:
        raise AuthorizationError("untrusted authorization issuer")
    if payload.get("audience") != expected_audience:
        raise AuthorizationError("authorization audience mismatch")
    expiry = payload.get("expires_at")
    if not isinstance(expiry, int):
        raise AuthorizationError("invalid authorization expiry")
    if (int(time.time()) if now is None else now) >= expiry:
        raise AuthorizationError("authorization expired")
    operation_id = body.get("operation_id")
    if not isinstance(operation_id, str) or not operation_id:
        raise AuthorizationError("missing operation identifier")
    if payload.get("operation_id") != operation_id:
        raise AuthorizationError("operation identifier mismatch")
    if payload.get("request_digest") != request_digest(body):
        raise AuthorizationError("request digest mismatch")
    if not isinstance(payload.get("policy_version"), str) or not payload["policy_version"]:
        raise AuthorizationError("missing policy version")
    return dict(payload)
