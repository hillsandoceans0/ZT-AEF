"""Ed25519 signing for one-way monitor-to-resource quarantine commands."""
import base64
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def decode_key(value: str, expected_length: int = 32) -> bytes:
    try:
        key = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise ValueError("quarantine key must be valid base64") from exc
    if len(key) != expected_length:
        raise ValueError("invalid Ed25519 key length")
    return key


def sign_quarantine_command(private_key: bytes, payload: dict) -> str:
    if len(private_key) != 32:
        raise ValueError("invalid Ed25519 private key length")
    signature = Ed25519PrivateKey.from_private_bytes(private_key).sign(canonical(payload))
    return base64.b64encode(signature).decode("ascii")


def verify_quarantine_command(public_key: bytes, payload: dict, signature: str) -> bool:
    if len(public_key) != 32:
        raise ValueError("invalid Ed25519 public key length")
    try:
        raw_signature = base64.b64decode(signature, validate=True)
        Ed25519PublicKey.from_public_bytes(public_key).verify(raw_signature, canonical(payload))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
