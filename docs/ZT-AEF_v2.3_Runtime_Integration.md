# ZT-AEF v2.3 — Runtime self-model and metacognitive integration

**Status:** Integration branch / implementation milestone in progress. Not production-certified.

## Objective

Connect the persistent self-model and independently validated experience ledger to the agent runtime. The runtime may compare its predictions and self-reports with verified outcomes, surface contradictions, and propose revised metacognitive state. It never gains execution authority from this process.

## Components introduced

- `self_model_client.py`: mTLS agent client for current self-model, history, validated experience reads, and revision-checked snapshot writes.
- `network_isolation/experience_validation_service.py`: separate mTLS service. Only the monitor workload identity may submit a validation request. The service requires a consistent three-source monitor result, signs the canonical experience envelope using a dedicated AWS KMS Ed25519 key, and stores it through `PostgresSelfModelStore`.
- `metacognitive_runtime.py`: deterministic contradiction evaluator comparing agent predictions with validator-signed outcomes and independent runtime-integrity evidence.
- `runtime_integrity_evidence.py`: agent-side Ed25519 verifier for signed decisions from the independent hardware-attestation service. A durable replay guard atomically enforces strictly increasing sequence numbers and one-time event IDs. SQLite WAL with FULL synchronous commits is provided for single-host deployments; PostgreSQL advisory-lock transactions support shared multi-host deployments. Replay-store errors fail closed.
- `runtime_attestation.py`: dedicated KMS decision signer that can sign only accepted results returned by the hardware-quote verifier. The actual TPM/Nitro/TEE quote provider remains deployment-specific and must be configured.
- `monitor_service.py`: queues a consistent three-source result for experience validation over mTLS.
- Monitor persistence includes a separate experience-validation outbox in SQLite and PostgreSQL. Workers atomically claim due records with expiring leases (SQLite write transactions for single-host operation; PostgreSQL `FOR UPDATE SKIP LOCKED` for concurrent workers). Failed deliveries use capped exponential backoff, leases are reclaimable after expiry, and repeated failures enter a durable dead-letter state. The deterministic event ID and validator-side uniqueness constraint make retries idempotent. Only an explicit `VALIDATED` response acknowledges delivery.
- `compose.production-trust.yaml`: adds the validator service to the production-trust profile and mounts dedicated server/client certificates.

## Learning and contradiction rules

1. Agent predictions are hypotheses, not observations.
2. Only records persisted after independent monitor reconciliation and KMS signing may enter the validated experience ledger.
3. A prediction/outcome mismatch creates a contradiction record and adjusts confidence/uncertainty conservatively.
4. A failed operation does not automatically remove a capability claim. Capability claims remain hypotheses until supported by repeated, scoped evidence and explicit governance.
5. Independently reported runtime compromise produces a critical contradiction and marks the proposed self-model as compromised.
6. Unverified runtime integrity produces an UNKNOWN integrity state and cannot be treated as healthy.
7. Self-model revisions are append-only, revision-checked, and may cite only validated experience IDs already stored for that agent.

## Security boundary

- The agent can submit self-reported snapshots, but cannot mint validator signatures or write experience records.
- The experience validator accepts validation requests only from the monitor's mTLS workload identity.
- The validator signs with a dedicated KMS Ed25519 key, distinct from the human approval-authority key.
- The service does not issue resource capabilities or approvals.
- Every protected action continues through the independent gateway, approval authority, PEP, resource verifier, and monitor enforcement path. Metacognitive output is advisory/veto evidence only.
- A compromised monitor or its trust roots remain within the stated threat model; mTLS authenticates the monitor workload, not the physical truth of its observations.

## Deployment requirements

Configure:
- `ZT_AEF_AGENT_ID`
- `EXPERIENCE_VALIDATOR_ID`
- `EXPERIENCE_VALIDATOR_KMS_KEY_ID` (dedicated enabled Ed25519 KMS signing key)
- `SELF_MODEL_DATABASE_URL` (TLS-verified PostgreSQL DSN)
- `self-model-server.crt/key`
- `monitor-self-model-client.crt/key`
- Agent-side runtime-integrity trust configuration: pinned Ed25519 public key for the dedicated attestation-service KMS key, exact verifier ID, expected agent ID, bounded evidence age, and a durable replay-store DSN/path. Use a TLS-verified PostgreSQL replay store for multi-host deployments; use a persistent, access-restricted local volume for SQLite single-host deployments.

The validator IAM role should have only `DescribeKey`, `GetPublicKey`, and `Sign` for its dedicated key ARN, restricted to `ED25519_SHA_512`. The monitor client certificate must carry the exact URI SAN `spiffe://ztaef/monitor`; the agent client certificate must carry `spiffe://ztaef/agent`.

## Verification scope and remaining work

Unit tests cover contradiction handling, validated-evidence provenance, capability-claim conservatism, integrity disagreement, replay rejection, sequence rollback rejection, acceptance of higher sequences, and persistence across verifier restart. Outbox tests cover lease exclusivity, lease expiry/reclaim, retry scheduling, and dead-lettering. PostgreSQL integration tests cover replay persistence, rollback rejection, concurrent-worker atomicity, and concurrent outbox claims. The latest verified CI run passed 222 discovered unit tests (204 passed; 18 PostgreSQL-only tests run in the dedicated job), all 18 PostgreSQL integration tests, Compose validation, reference-gateway tests, and the isolated network-path bypass probe.

Remaining integration work includes:
- Wire the adapter into the target runtime lifecycle and initialize its first self-model.
- Connect dead-letter state to operational alerting/metrics and validate lease recovery under process termination and real multi-replica deployment.
- Add a production integration probe with real KMS and managed PostgreSQL, plus mTLS negative tests for the new service.
- Add calibrated multi-observation capability updates rather than adjusting capability claims from single outcomes.
- Connect metacognitive anomaly outputs to the live autonomy evaluator as a veto/escalation input, without allowing them to create authority.
- Test revocation, key rotation, validator outage, concurrent self-model revisions, and monitor/validator compromise boundaries.

This implementation establishes functional metacognitive mechanisms, not phenomenal consciousness.
