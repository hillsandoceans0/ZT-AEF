# Production-trust identity and approval profile

This optional Compose profile replaces the fixture approval authority with an OIDC-authenticated, AWS-KMS-backed approval path. It is a production-oriented integration scaffold; it is not a deployment certification and does not make the ordinary fixture profile production secure.

## Trust path

1. A human authenticates with the configured OIDC provider. The token must have a valid signature, issuer, audience, subject, issue/expiry/authentication times, unique `jti`, an allowed `acr`, and the required phishing-resistant `amr` (default: `webauthn`). The default token-use claim is Cognito's `id`; configure it explicitly for another provider.
2. An identity administrator enrolls the person's OIDC issuer/subject against a distinct AWS KMS Ed25519 signing key. Approver enrollment requires one identity administrator; BOARD enrollment requires two distinct administrators. Self-enrollment is denied. Administrator membership comes from the signed `cognito:groups` claim.
3. The human approval endpoint signs the exact canonical request digest using the enrolled KMS key. The same OIDC `jti` cannot be reused.
4. Approval envelopes are stored durably and immutably while valid. A consumed or expired approval can be replaced only by a fresh human action; the replacement is recorded in the append-only hash-chained audit. The authority retrieves the exact digest's pending approvals, asks the identity service to re-verify every signature against active enrollment, derives board membership from the registry, enforces impact-tier quorum, and atomically consumes the approved set.
5. The authority signs the short-lived resource capability using a separate KMS Ed25519 key. The resource verifies it with only the exported raw public key. The authority refuses startup if its KMS public key differs from the key configured at the resource.

The identity service requires mutual TLS for every connection. Its internal endpoints additionally require a high-entropy bearer token. The authority's identity-service client certificate must chain to the configured CA; the server certificate must contain `identity_service` in its DNS SAN. Keep the CA, server private key, and authority client private key in a managed secret store, not in this repository.

## Required infrastructure and secrets

- Trusted OIDC issuer and separate human/admin app clients (or equivalent audiences), with signed phishing-resistant authentication claims.
- One enabled AWS KMS Ed25519 `SIGN_VERIFY` key per approver, plus a separate authority issuer key. Private key material must remain in KMS.
- Distinct least-privilege IAM roles: the identity service needs `DescribeKey`, `GetPublicKey`, and `Sign` for enrolled approver keys; the authority needs those operations only for its issuer key. Restrict resources to exact key ARNs and signing algorithm `ED25519_SHA_512`.
- A 32+ character random `IDENTITY_INTERNAL_TOKEN`, delivered through a secret manager.
- An mTLS CA, identity-service server certificate/key, and authority client certificate/key.
- Persistent storage for `identity_data`. The current implementation uses SQLite and is single-node; do not run multiple identity-service replicas against a shared SQLite file.

Create AWS KMS keys with key spec `ECC_NIST_EDWARDS25519` and key usage `SIGN_VERIFY`. Export only the public key for the resource configuration:

```bash
AWS_REGION=ap-south-1 KMS_KEY_ID=<issuer-key-arn> python kms_export_public_key.py
```

The printed base64 value is the raw Ed25519 public key. Supply it as `RESOURCE_ISSUER_PUBLIC_KEY`; it is not secret. Use the same value in the resource service. Approver key ARNs are supplied to the governed enrollment endpoint; do not upload private keys.

## OIDC configuration

Required environment variables for the Compose profile:

- `HUMAN_OIDC_ISSUER`, `HUMAN_OIDC_AUDIENCE`, `HUMAN_OIDC_JWKS_URL`, `HUMAN_OIDC_ALLOWED_ACR`.
- `HUMAN_OIDC_REQUIRED_AMR` (defaults to `webauthn`), `HUMAN_OIDC_TOKEN_USE` (defaults to `id`).
- `ADMIN_OIDC_ISSUER`, `ADMIN_OIDC_AUDIENCE`, `ADMIN_OIDC_JWKS_URL`, `ADMIN_OIDC_ALLOWED_ACR`.
- `ADMIN_OIDC_REQUIRED_AMR`, `ADMIN_OIDC_TOKEN_USE`, `IDENTITY_ADMIN_GROUP`.
- `AWS_REGION`, `ISSUER_KMS_KEY_ID`, `RESOURCE_ISSUER_PUBLIC_KEY`, `IDENTITY_INTERNAL_TOKEN`, `ZT_AEF_TLS_DIR`.

The verifier intentionally requires `acr` and `amr`; do not weaken these claims merely to make a provider pass. Confirm the exact claim semantics and phishing-resistant authenticator assurance with the selected IdP before deployment.

## API contract

All endpoints are HTTPS with mandatory client-certificate authentication. Human/admin endpoints also require a valid OIDC bearer token.

- `POST /approve`: `{ "request": <exact request>, "decision": "APPROVE" | "DENY" }`; signed approval is stored and returned.
- `POST /enroll`: `{ "issuer": "...", "subject": "...", "approver_id": "...", "role": "APPROVER" | "BOARD", "key_id": "...", "kms_key_id": "...", "valid_from": 0, "valid_until": 0 }`; send the first admin token in `Authorization: Bearer ...` and, for BOARD enrollment, a second distinct admin token in `X-Second-Admin-Authorization: Bearer ...`.
- `POST /revoke`: bearer token plus `issuer`, `subject`, and non-empty `reason`.
- `POST /rotate-key`: one admin authorization for APPROVER keys or two distinct admin authorizations for BOARD keys, plus `issuer`, `subject`, new `key_id`, new `kms_key_id`, and validity interval. Send the tokens in the same Authorization headers as enrollment; do not put bearer tokens in the JSON body. Rotation immediately replaces the active public key; the prior key metadata is retained in the hash-chained registry history. New human approvals must use the new KMS key version.
- Internal authority-only endpoints: `GET /approvals/{request_digest}`, `POST /verify-approval`, and `POST /consume-approvals`. They require the internal bearer token and mTLS.

No approval UI is included yet. A production portal or trusted enterprise approval application must call these endpoints through a TLS ingress that preserves the mTLS trust boundary and never exposes the internal token to browsers.

## Launch

After provisioning the OIDC clients, KMS keys, IAM roles, mTLS certificates, and environment variables:

```bash
docker compose -f compose.yaml -f compose.production-trust.yaml \
  --profile production-trust up -d monitor resource gateway
```

The profile replaces the gateway's authority URL and the resource's issuer public key. The fixture approval harness is not used for this production-trust path. Submit an approval from an authenticated human client before attempting an operation.

## Explicit limitations

- The active identity/approval services are now wired to OIDC and KMS, but the deployment still needs real IdP configuration, provisioned KMS keys/IAM roles, managed TLS material, a human approval portal, monitoring, backup/restore, and operational key-revocation procedures.
- Identity and approval persistence is SQLite on one node. The next distributed-enforcement milestone must migrate these stores and replay/consumption transactions to PostgreSQL or another strongly consistent database before multi-replica deployment.
- The authority-to-gateway hop is currently on the private Docker gateway-auth network; this profile does not yet enforce mTLS on that hop. Production deployment must add workload identity/mTLS there or place the gateway and authority behind a service mesh with authenticated identities.
- The resource's public verification key is configured out-of-band. Key rotation/overlap and emergency revocation need an operational control plane.
- CI can test cryptographic and policy behavior with fake OIDC/KMS implementations, but cannot prove your real IdP claims, AWS IAM policies, KMS key configuration, TLS issuance, or production network controls. Those require an environment-specific acceptance test.
