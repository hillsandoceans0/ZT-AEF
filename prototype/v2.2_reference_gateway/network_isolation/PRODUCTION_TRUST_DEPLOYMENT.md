# Production-trust identity and approval profile

This optional Compose profile replaces the fixture approval authority with an OIDC-authenticated, AWS-KMS-backed approval path. It is a production-oriented integration scaffold; it is not a deployment certification and does not make the ordinary fixture profile production secure.

## Trust path

1. A human authenticates with the configured OIDC provider. The token must have a valid signature, issuer, audience, subject, issue/expiry/authentication times, unique `jti`, an allowed `acr`, and the required phishing-resistant `amr` (default: `webauthn`). The default token-use claim is Cognito's `id`; configure it explicitly for another provider.
2. An identity administrator enrolls the person's OIDC issuer/subject against a distinct AWS KMS Ed25519 signing key. Approver enrollment requires one identity administrator; BOARD enrollment requires two distinct administrators. Self-enrollment is denied. Administrator membership comes from the signed `cognito:groups` claim.
3. The human approval endpoint signs the exact canonical request digest using the enrolled KMS key. The same OIDC `jti` cannot be reused.
4. Approval envelopes are stored durably and immutably while valid. A consumed or expired approval can be replaced only by a fresh human action; the replacement is recorded in the append-only hash-chained audit. The authority retrieves the exact digest's pending approvals, asks the identity service to re-verify every signature against active enrollment, derives board membership from the registry, enforces impact-tier quorum, and atomically consumes the approved set.
5. The authority signs the short-lived resource capability using a separate KMS Ed25519 key. The resource verifies it with only the exported raw public key. The authority refuses startup if its KMS public key differs from the key configured at the resource.

The identity service, agent-to-gateway, gateway-to-authority, agent/PEP/resource-to-monitor, and gateway/monitor-to-resource connections require mutual TLS. Server certificates must contain `identity_service`, `production_approval_authority`, `gateway`, `monitor`, and `resource` respectively in their DNS SANs. The identity service validates the authority client certificate; the gateway validates the agent client certificate; the authority validates the gateway client certificate; the monitor validates agent, gateway and resource client certificates; the resource validates separate gateway and monitor client certificates. The production-trust Compose profile expects external PostgreSQL DSNs and uses `IDENTITY_DATABASE_URL` and `RESOURCE_DATABASE_URL` to connect the identity and resource roles. The optional local overlay adds a single-node PostgreSQL container for integration testing. Its internal endpoints additionally require a high-entropy bearer token. Use `identity-server.crt/key`, `authority-server.crt/key`, `authority-client.crt/key`, `gateway-server.crt/key`, `gateway-client.crt/key`, `agent-gateway-client.crt/key`, `approval-portal-client.crt/key`, `identity-admin-portal-client.crt/key`, `monitor-server.crt/key`, `agent-monitor-client.crt/key`, `gateway-monitor-client.crt/key`, `resource-monitor-client.crt/key`, `resource-server.crt/key`, `gateway-resource-client.crt/key`, and `monitor-resource-client.crt/key`, all issued by the configured internal CA. The authority's identity-service client certificate must chain to the CA; the gateway client certificate must also chain to the CA. Keep the CA, server private key, and authority client private key in a managed secret store, not in this repository.

## Required infrastructure and secrets

- Trusted OIDC issuer and separate human/admin app clients (or equivalent audiences), with signed phishing-resistant authentication claims.
- One enabled AWS KMS Ed25519 `SIGN_VERIFY` key per approver, plus a separate authority issuer key. Private key material must remain in KMS.
- Distinct least-privilege IAM roles: the identity service needs `DescribeKey`, `GetPublicKey`, and `Sign` for enrolled approver keys; the authority needs those operations only for its issuer key. Restrict resources to exact key ARNs and signing algorithm `ED25519_SHA_512`.
- A 32+ character random `IDENTITY_INTERNAL_TOKEN`, delivered through a secret manager.
- An mTLS CA, identity/authority/gateway/monitor/resource server certificates, plus distinct authority, gateway, agent, monitor, and resource client certificates.
- A PostgreSQL database with distinct least-privilege identity-service and resource-service roles. The profile's bundled PostgreSQL container is for local integration only; production should use managed HA PostgreSQL (for example, multi-AZ RDS) with TLS verification, synchronous commit policy, backups, PITR, and tested failover.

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
- `IDENTITY_DATABASE_URL`, `RESOURCE_DATABASE_URL`, `MONITOR_DATABASE_URL`, and `TELEMETRY_DATABASE_URL`, using separate least-privilege database roles and TLS verification for managed PostgreSQL.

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

After provisioning the OIDC clients, KMS keys, IAM roles, mTLS certificates, external PostgreSQL, and environment variables, launch with the managed database DSNs (use `sslmode=verify-full` and the provider CA):

```bash
docker compose -f compose.yaml -f compose.production-trust.yaml \
  --profile production-trust up -d experience_validator monitor resource gateway
```

The profile replaces the gateway's authority URL and the resource's issuer public key and switches identity/approval/resource/counter state to PostgreSQL. It does not start a database; provide TLS-verified `IDENTITY_DATABASE_URL` and `RESOURCE_DATABASE_URL` values for separate restricted roles. The fixture approval harness is not used for this production-trust path. Submit an approval from an authenticated human client before attempting an operation.

## Explicit limitations

- The active identity/approval services are now wired to OIDC and KMS, and production-trust persistence uses PostgreSQL. Deployment still needs real IdP configuration, provisioned KMS keys/IAM roles, managed TLS material, a human approval portal, monitoring, backup/restore, tested HA/failover, and operational key-revocation procedures.
- The production-trust profile now uses PostgreSQL transactions for identity enrollment/revocation/key rotation, approval persistence/one-use consumption, resource quarantine/write replay, and agent/PEP/resource sequence allocation. These transactions coordinate across service processes on one PostgreSQL primary. The core profile expects an external PostgreSQL DSN; an optional local Compose overlay provides a single-node PostgreSQL container for integration testing. Multi-replica production requires a managed HA PostgreSQL service and separate database roles. Monitor correlation, telemetry challenge consumption/rate limits, containment outbox, resource quarantine/write replay, identity/approval state, and source sequence counters all have PostgreSQL-backed implementations in the production profile. Multiple monitor/authority/resource processes can coordinate through one strongly consistent PostgreSQL primary; production HA/failover remains an infrastructure acceptance requirement.
- The gateway-to-authority, agent/PEP/resource-to-monitor, gateway-to-resource, and monitor-to-resource hops use mTLS in the production profile. Telemetry events also retain independent per-source Ed25519 challenge signatures, so transport identity and event-source authentication are separate controls.
- The resource's public verification key is configured out-of-band. Key rotation/overlap and emergency revocation need an operational control plane.
- CI can test cryptographic and policy behavior with fake OIDC/KMS implementations, but cannot prove your real IdP claims, AWS IAM policies, KMS key configuration, TLS issuance, or production network controls. Those require an environment-specific acceptance test.


### Local PostgreSQL integration profile

For local CI-style integration only, provide a local password and DSNs that point to the Compose service, then add the local overlay/profile:

```bash
export POSTGRES_PASSWORD='<local-only-secret>'
export IDENTITY_DATABASE_URL="postgresql://ztaef:${POSTGRES_PASSWORD}@postgres:5432/ztaef?sslmode=disable"
export RESOURCE_DATABASE_URL="postgresql://ztaef:${POSTGRES_PASSWORD}@postgres:5432/ztaef?sslmode=disable"
export MONITOR_DATABASE_URL="postgresql://ztaef:${POSTGRES_PASSWORD}@postgres:5432/ztaef?sslmode=disable"
export TELEMETRY_DATABASE_URL="postgresql://ztaef:${POSTGRES_PASSWORD}@postgres:5432/ztaef?sslmode=disable"
docker compose -f compose.yaml -f compose.production-trust.yaml \
  -f compose.production-trust.local.yaml \
  --profile production-trust --profile local-postgres up -d monitor resource gateway
```

Do not use `sslmode=disable` against a production database. For production, use separate database roles and TLS certificate verification. The local container is a single PostgreSQL instance and does not demonstrate HA or failover.


## Hardware/runtime attestation boundary

`runtime_attestation.py` now defines a provider-neutral quote-verification contract, a measured-runtime allowlist/PCR policy, one-use operation-bound challenges, and explicit fail-closed behavior. `PostgresRuntimeAttestationStore` persists challenge consumption and per-source monotonic sequence state. Tests use a deliberately fake quote provider to verify payload binding, replay protection, freshness, measurement allowlists, PCR policy, and the unconfigured-provider denial path.

**This is not yet hardware attestation in the live execution path.** No TPM 2.0, AWS Nitro Enclaves, Intel TDX/SGX, or other hardware quote provider is configured in this repository or CI. The default provider rejects every quote. The fake provider tests the contract only; it is not evidence of a hardware root of trust. Before claiming hardware-backed runtime assurance, select the actual deployment platform, implement its quote-chain/event-log verifier, provision attestation keys and PCR/measurement policy, wire the result into the monitor's pre-dispatch gate and resource-side acceptance policy, and run acceptance tests on that hardware.

## Route-level complete-mediation boundary

The production profile requires mTLS on agent-to-gateway, gateway-to-authority, authority-to-identity, agent/PEP/resource-to-monitor, gateway-to-resource, and monitor-to-resource links. TLS certificate-chain validation is followed by exact SPIFFE URI-SAN authorization. The gateway accepts the agent workload identity; the authority accepts the gateway identity; the resource permits gateway identity for writes and monitor identity for quarantine; and the monitor binds evidence endpoints to agent, gateway/PEP, and resource identities. The identity API separates approval-portal, identity-admin-portal, and authority callers.

This is complete mediation for the documented HTTP service routes in the prototype. It does not prove mediation of host processes, privileged containers, alternate physical interfaces, storage devices, hypervisor/firmware channels, or side effects outside the resource service. Those require deployment-specific host hardening, measured boot, platform controls, and adversarial testing.


## Runtime self-model and independent experience validation (v2.3 integration branch)

The v2.3 integration adds an `experience_validator` service and an agent-side
`self_model_client.py` adapter. The monitor may submit a result only after it
has reconciled agent, PEP, and resource evidence as `CONSISTENT`. The validator
accepts that request only over mTLS from `spiffe://ztaef/monitor`, signs the
canonical experience envelope with a dedicated AWS KMS Ed25519 key, and records
it through the PostgreSQL self-model store. The agent can read validated
experience and submit its own self-reported snapshot over mTLS, but cannot
write to the experience ledger or mint validator signatures.

Required additional settings:

- `ZT_AEF_AGENT_ID`: configured stable agent identifier.
- `EXPERIENCE_VALIDATOR_ID`: stable validator identity recorded in each signed event.
- `EXPERIENCE_VALIDATOR_KMS_KEY_ID`: dedicated enabled Ed25519 `SIGN_VERIFY` key, distinct from the approval-authority issuer key.
- `SELF_MODEL_DATABASE_URL`: TLS-verified PostgreSQL DSN for the self-model and experience tables.

Additional certificates in `ZT_AEF_TLS_DIR`:

- `self-model-server.crt/key`: validator/self-model service server identity (`spiffe://ztaef/experience-validator`).
- `monitor-self-model-client.crt/key`: monitor client identity (`spiffe://ztaef/monitor`).
- The service certificate must also include DNS SAN `experience_validator` for the Compose service URL. The agent uses its existing agent client identity (`spiffe://ztaef/agent`) when connecting to the self-model service.

The validator IAM role should be restricted to `DescribeKey`, `GetPublicKey`,
and `Sign` on the exact validator key ARN and signing algorithm
`ED25519_SHA_512`. Do not reuse the human approval or resource-capability
issuer key.

The metacognitive engine compares agent predictions with validator-signed
experience and independently supplied runtime-integrity evidence. Missing
runtime-integrity evidence produces an UNKNOWN integrity state; reported
compromise produces COMPROMISED. A single failed operation never deletes a
capability claim. The agent-side adapter proposes a revision-checked self-model
update; the existing gateway/PEP/resource authorization path remains mandatory.

This branch is an integration step, not a production deployment certification.
Monitor-to-validator delivery occurs after successful monitor ingestion and is
retried when an authorized operation-status poll finds the stored resource
evidence. A durable validator-delivery outbox and a real KMS/PostgreSQL/mTLS
end-to-end acceptance probe remain required before production rollout.
