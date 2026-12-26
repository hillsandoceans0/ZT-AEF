"""Export the raw Ed25519 public key corresponding to an AWS KMS signing key."""
import base64
import os

import boto3
from cryptography.hazmat.primitives import serialization

region = os.environ.get("AWS_REGION")
key_id = os.environ["KMS_KEY_ID"]
kms = boto3.client("kms", region_name=region)
metadata = kms.describe_key(KeyId=key_id)["KeyMetadata"]
if (metadata.get("KeySpec") != "ECC_NIST_EDWARDS25519"
        or metadata.get("KeyUsage") != "SIGN_VERIFY"
        or metadata.get("KeyState") != "Enabled"
        or "ED25519_SHA_512" not in metadata.get("SigningAlgorithms", [])):
    raise SystemExit("KMS key must be an enabled ED25519 SIGN_VERIFY key")
result = kms.get_public_key(KeyId=key_id)
key = serialization.load_der_public_key(result["PublicKey"])
raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
if len(raw) != 32:
    raise SystemExit("unexpected Ed25519 public-key length")
print(base64.b64encode(raw).decode("ascii"))
