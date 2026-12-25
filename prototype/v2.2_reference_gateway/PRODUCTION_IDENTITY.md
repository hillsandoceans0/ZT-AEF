# Production identity and human-approval boundary

## Status

The repository contains OIDC verification, AWS Cognito policy configuration, an AWS KMS Ed25519 adapter, durable enrollment/revocation primitives, and a governed identity-administration service in `network_isolation/production_identity.py`.

**This is not yet a live production identity path.** The active Docker approval integration still uses deterministic, publicly known test identities. Do not deploy it as evidence of authenticated human approval.

## AWS identity profile

The selected provider profile is Amazon Cognito User Pools plus AWS KMS.

### Cognito approval authentication

`OIDCConfig.amazon_cognito(...)` derives the User Pool issuer and JWKS endpoint, pins the app-client audience, requires an ID token (`token_use=id`), and requires:

- ACR `urn:cognito:loa:3`.
- AMR `swk` (platform passkey) or `hwk` (roaming/hardware passkey).
- A recent `auth_time` (five-minute default).

The AMR check is essential: Cognito also assigns ACR level 3 to password plus SMS/email OTP. ACR level 3 alone does **not** prove passkey authentication.

Cognito setup requirements before enabling this policy:

- User Pool feature plan: Essentials or Plus; passkeys are not available on Lite.
- Choice-based sign-in using the `USER_AUTH` flow and an app client configured for `ALLOW_USER_AUTH`.
- Enable WebAuthn passkeys and set user verification to **Required**.
- Set a stable relying-party ID matching the approval portal's production domain.
- Configure an app client dedicated to human approval and a separate app client/audience for identity administrators.
- Verify that the target pool and region actually emit `acr` and `amr` claims. AWS documents this feature as a gradual rollout, so do not assume it is available in every pool.
- Keep the admin group `ztaef-identity-admins` under separately controlled IdP administration. Ordinary approvers must not be able to add themselves to it.

Cognito ACR/AMR claims describe the authentication method; they do not establish that the person is authorized to approve ZT-AEF operations. That authorization comes from the independently governed enrollment registry.

### AWS KMS signing

`AwsKmsEd25519Provider` uses AWS KMS Ed25519 keys with `KeySpec=ECC_NIST_EDWARDS25519` and `SigningAlgorithm=ED25519_SHA_512`. It validates key metadata and retrieves only the public key. Private key material never leaves KMS.

Create a separate customer-managed signing key for every approver. Use a dedicated workload IAM role for the approval service. Its key policy and IAM policy should allow only the required operations on explicit key ARNs:

- `kms:Sign`
- `kms:GetPublicKey`
- `kms:DescribeKey`

Constrain signing to `ED25519_SHA_512`. Do not give the gateway, agent, identity administrator, or general application role signing access. The service constructor uses the AWS SDK default credential chain; use workload roles rather than static credentials.

## Implemented building blocks

1. **OIDC verification.** JWT signature verification through JWKS, strict issuer/audience checks, algorithm allow-listing, required subject/token/time claims, and explicit time validation.
2. **Recent phishing-resistant authentication.** Provider-specific ACR/AMR policy and a five-minute default authentication freshness limit.
3. **Governed identity administration.** `IdentityAdminService` accepts tokens from a separately configured admin OIDC verifier. It requires the signed Cognito group claim `cognito:groups` to contain `ztaef-identity-admins`. APPROVER enrollment requires one identity administrator; BOARD enrollment requires two distinct identity administrators. Administrators cannot enroll themselves. The service obtains the public key from the specified KMS key, binds it to the registry record, consumes each admin token once, and supports separately authorized revocation.
4. **Durable enrollment registry.** SQLite binds issuer + immutable subject to approver ID, role, key version, KMS key ID, public key, and validity interval. Revocation is transactional and checked before every approval. Duplicate subjects and key bindings fail closed.
5. **Protected signing.** Per-approver KMS signing, with public-key equality checked against the enrollment record.
6. **Request-bound human approval.** The approval service resolves the enrolled subject, consumes the OIDC `jti` once, hashes the canonical request, and signs the decision.
7. **Local audit chain.** Enrollment, revocation, and token consumption append to a hash-linked SQLite audit sequence.

The administration service is currently a library/service layer, not an exposed HTTP endpoint or deployed Cognito app. Its verifier must be configured with a different Cognito app-client audience from the approval verifier. The signed Cognito group claim must be sourced from IdP-managed group membership, not a client-writable custom attribute.

## Tests

The test suite covers OIDC issuer/audience/signature and assurance rejection, Cognito passkey vs password/OTP claims, ID-token enforcement, stale/future authentication times, enrollment durability and uniqueness, revocation, audit-chain integrity, KMS key handling, request-bound signatures, token replay, admin-group enforcement, self-enrollment rejection, and one-/two-admin enrollment quorum.

Run from `prototype/v2.2_reference_gateway`:

```bash
python -m pip install -r requirements-production.txt cryptography==44.0.2
python -m unittest discover -s tests -v
```

## Remaining integration work — required before production

- Provision and configure the actual Cognito User Pool, approval/admin app clients, passkey policy, admin group, and stable RP ID. Verify ACR/AMR claim issuance in the selected AWS region and pool.
- Expose `IdentityAdminService` through a narrowly scoped admin-only endpoint or governed CLI. Network isolation, TLS, request schema validation, rate limits, and transport-level tests remain to be implemented.
- Establish a real, independently governed identity-administrator onboarding and recovery process. The admin group itself is a critical trust root.
- Provision one enabled Ed25519 KMS key per approver and enforce least-privilege IAM/key policies.
- Build the production approval portal. Require an explicit human confirmation bound to an immutable request digest; never let the browser or gateway alter the request after confirmation.
- Connect the approval service and authority to production enrollment records. Verify identity subject, key version, role, authentication assurance, policy version, exact request digest, expiry, and quorum at the authority.
- Replace the in-memory decision store and resource replay set with transactional durable storage and sink-native idempotency. SQLite here is a single-node reference backend, not distributed coordination.
- Anchor audit-chain checkpoints outside the database in a separately controlled append-only service. A local hash chain cannot stop an administrator with database control from rewriting the entire chain.
- Add key rotation, emergency revocation propagation, backup/restore, operational monitoring, incident response, and end-to-end adversarial tests against the real Cognito/KMS deployment.

Until these integration steps are complete and tested, the production identity path remains **disabled** and the existing Docker proof remains a deterministic test demonstration only.
