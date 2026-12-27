"""Verification of independently signed approver enrollment records.

The test registry attests only to fixture key enrollment. It does not authenticate
real people; production must replace it with a trusted identity provider.
"""
from collections.abc import Mapping
from dynamic_approval import decode_key, verify_payload


class IdentityDenied(PermissionError):
    pass


def verify_identity_record(envelope, registry_public_key, expected_subject, *, now):
    if not isinstance(envelope, Mapping):
        raise IdentityDenied("MALFORMED_IDENTITY_RECORD")
    payload, signature = envelope.get("payload"), envelope.get("signature")
    if not isinstance(payload, Mapping) or not isinstance(signature, str):
        raise IdentityDenied("MALFORMED_IDENTITY_RECORD")
    if not verify_payload(registry_public_key, payload, signature):
        raise IdentityDenied("INVALID_IDENTITY_REGISTRY_SIGNATURE")
    if payload.get("subject_id") != expected_subject:
        raise IdentityDenied("IDENTITY_SUBJECT_MISMATCH")
    if payload.get("status") != "ACTIVE":
        raise IdentityDenied("IDENTITY_NOT_ACTIVE")
    if payload.get("identity_provider") != "ztaef-test-identity-registry":
        raise IdentityDenied("UNTRUSTED_IDENTITY_PROVIDER")
    if payload.get("assurance") != "TEST_FIXTURE_ONLY":
        raise IdentityDenied("UNSUPPORTED_IDENTITY_ASSURANCE")
    if payload.get("role") not in {"APPROVER", "BOARD"}:
        raise IdentityDenied("INVALID_APPROVER_ROLE")
    if not isinstance(payload.get("key_id"), str) or not payload["key_id"]:
        raise IdentityDenied("MISSING_KEY_ID")
    try:
        public_key = decode_key(payload.get("public_key", ""))
    except ValueError as exc:
        raise IdentityDenied("INVALID_REGISTERED_PUBLIC_KEY") from exc
    valid_from, valid_until = payload.get("valid_from"), payload.get("valid_until")
    if (not isinstance(valid_from, int) or not isinstance(valid_until, int)
            or not valid_from <= now < valid_until):
        raise IdentityDenied("IDENTITY_RECORD_EXPIRED_OR_NOT_YET_VALID")
    return {**dict(payload), "public_key_bytes": public_key}
