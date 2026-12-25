# Production identity and human-approval boundary

## Status

The repository now contains tested, provider-adapter primitives for a production identity boundary in \`network_isolation/production_identity.py\`. They are **not yet wired into the active Docker approval path**. The Docker integration still uses deterministic, publicly known test identities and must continue to be treated as a test fixture. Do not deploy that path as evidence of authenticated human approval.

This milestone adds and tests the following building blocks:

1. **OIDC verification.** JWT signature verification through the configured JWKS endpoint, strict issuer and audience checks, algorithm allow-listing, required \`sub\`, \`jti\`, \`iat\`, \`exp\`, and \`auth_time\` claims, and explicit time validation against an injectable clock.
2. **Strong, recent authentication.** The verifier requires a configured high-assurance \`acr\`, configured \`amr\` values (default: \`webauthn\`), and recent step-up authentication (default maximum age: five minutes). The relying party must map its IdP's documented phishing-resistant authentication claims to these values; a generic \`mfa\` claim alone is not accepted by default.
3. **Durable enrollment and revocation.** A SQLite registry binds the trusted issuer and immutable subject to a unique approver ID, role, key version, KMS key ID, public key, and validity interval. Revocation is transactional and checked before each approval. Duplicate enrollment and duplicate key bindings fail closed.
4. **Protected signing keys.** \`AwsKmsEd25519Provider\` signs using AWS KMS Ed25519 keys; private key bytes are never returned to the application. It checks key type, enabled state, signing usage, and supported signing algorithm. The public key retrieved from KMS must match the enrollment record.
5. **Request-bound approval.** \`HumanApprovalService\` requires a Bearer token, resolves the active enrolled subject, consumes the OIDC \`jti\` once in a transaction, hashes the exact canonical request, and signs the decision using the approver's KMS key. \`verify_human_approval\` verifies the resulting Ed25519 signature.
6. **Tamper-evident local audit chain.** Enrollment, revocation, and one-use token consumption append to a hash-linked SQLite audit sequence.

## Tests

The new \`tests/test_production_identity.py\` suite covers OIDC issuer/audience/signature and assurance rejection, stale/future authentication times, enrollment durability and uniqueness, revocation, audit-chain integrity, KMS key handling, exact-request approval binding, signature verification, and OIDC token replay rejection.

Install test dependencies and run the complete suite:

\`\`\`bash
python -m pip install cryptography==44.0.2 'PyJWT[crypto]==2.10.1'
python -m unittest discover -s tests -v
\`\`\`

The optional production dependency list is in \`requirements-production.txt\`; it includes the AWS SDK for a deployment that injects a configured KMS client.

## Remaining integration work — required before production

These primitives are not a deployable end-to-end human approval service yet. The following work remains:

- Select and configure the actual trusted IdP (issuer, audience, JWKS endpoint, allowed \`acr\`, and provider-specific \`amr\` mapping).
- Implement the authenticated enrollment/revocation administration endpoint or governed enrollment CLI. Enrollment must be approved by a separately authorized identity administrator; an ordinary approver must not be able to self-enroll or self-assign a BOARD role.
- Provision one enabled Ed25519 KMS key per approver, with IAM/key policies that restrict signing to the approval service role. Keep KMS credentials out of source, images, and the gateway.
- Run the human approval service only on the isolated admin network. Bind an explicit user confirmation to one immutable request digest, then submit the signed decision to a durable decision store.
- Connect the authority to production enrollment records and verify the KMS-produced approval envelope, identity subject, key version, role, authentication assurance, policy version, and quorum. The current authority still consumes the fixture registry's signed record format.
- Replace the in-memory decision store and resource replay set with transactional durable storage and sink-native idempotency. SQLite is a single-node reference backend, not a multi-node coordination guarantee.
- Anchor audit-chain checkpoints outside the database (for example, a separately controlled append-only log). A local hash chain alone cannot prevent an administrator who controls the database from rewriting the entire chain.
- Add operational controls: key rotation, emergency revocation propagation, admin separation of duties, backup/restore, rate limits, monitoring, and adversarial tests of the actual IdP/KMS integration.

Until those items are completed and tested against the selected provider, the production identity path is **not enabled**, and the existing Docker proof remains a deterministic test demonstration only.
