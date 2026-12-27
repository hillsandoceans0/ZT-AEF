# Network isolation and resource-side authorization probe

The Docker Compose experiment separates the agent and protected resource into different networks. The agent can reach the gateway; the resource is attached only to an internal resource network; the gateway is the only service attached to both.

The protected resource now independently verifies a pre-issued, audience-bound authorization artifact against a key supplied only to the resource container. The gateway carries the artifact but does not receive the verification key. The resource validates issuer, audience, expiry, policy version, operation ID, and the canonical digest of the exact request. It rejects missing, forged, stale, replayed, or request-mismatched authorization. On success it returns a signed demonstration receipt with operation ID, request digest, outcome, observation time, and an in-process sequence number.

The agent probe attempts direct TCP connections using both the resource DNS name and known static IP; both must fail. It then submits a modified request, which the gateway rejects, followed by the exact fixture, which the resource independently authorizes and accepts.

## Run

```bash
docker compose up -d monitor resource gateway
docker compose run --rm gateway_attack_probe
docker compose run --rm agent_probe
docker compose down -v
```

## Security interpretation and limitations

This is a research demonstration, not a production identity or signing system. The request approvals and resource capabilities use Ed25519 signatures. The Docker harness uses deterministic, publicly known private-key fixtures; they demonstrate asymmetric verification, not secure human identity. The gateway cannot mint an artifact for changed request content using only its held fixture, but a compromised gateway can replay the static artifact until the resource consumes its operation ID. Resource replay state and receipt sequence are in-memory and single-process; the receipt is not durable audit or non-repudiation. The experiment does not prove host-level isolation, complete mediation, distributed replay safety, key custody, or resistance to privileged-container/host compromise. Production requires independently authenticated identity enrollment, private-key custody in hardware-backed or managed signing services, key rotation/revocation, durable atomic replay/idempotency at the sink, authenticated resource receipts, and adversarial tests against every real resource route.


## Compromised-gateway and live-monitor probes

The Compose topology now includes a separate adversarial probe attached to the resource network, representing a compromised gateway process with network reachability but without the resource authorization key. It verifies that missing authorization, a forged signature, and a request changed after authorization are rejected. It then exercises one pre-issued exact-request artifact once and confirms that the second use is rejected as a replay. The test fixture's one authorized use is deliberately isolated from the ordinary agent operation.

A live monitor service now receives three independently signed event types: agent intent, PEP authorization, and the resource's signed effect receipt. It correlates them by operation ID and exact request digest, then exposes a status endpoint. The agent probe succeeds only if the monitor reconciles the three sources as consistent. If the PEP cannot record its authorization event, it does not dispatch the resource request. If the resource cannot deliver its post-effect receipt, it reports an unresolved/UNKNOWN outcome rather than a clean success.

Run from this directory:

```bash
docker compose up --abort-on-container-exit --exit-code-from agent_probe
docker compose down -v
```

The attack probe is a separate container with the same resource-network reachability as the gateway, not a process-level compromise of the gateway container. The live monitor is an in-memory demonstration service: events are not durably persisted, its evidence and receipt channels still use HMAC lab fixtures, no active resource quarantine/revocation is wired to findings, and the monitor itself is not hardened against host or privileged-container compromise. A consistent triplet demonstrates correlation for this tested operation; it does not establish complete telemetry coverage, continuous monitoring, bounded detection latency for missing events, or production containment.

## Independent approval-decision path (latest prototype step)

Approval issuance no longer creates approver signatures inside the authority service. The flow now has a distinct admin-side decision intake service and test approval client:

- `approval_probe` runs on the isolated `approval_admin_net`, signs a request-bound decision using test-only approver fixtures, and submits it to `approval_decisions`.
- `approval_decisions` is reachable only on `approval_admin_net`; the gateway is not attached to that network.
- `approval_authority` is dual-homed on the gateway-authority network and admin network. It retrieves the exact-digest decision bundle from the decision service, verifies approver signatures, expiry, policy version, impact-tier quorum, and board quorum, then issues the resource capability.
- The gateway can ask the authority to authorize a request, but it cannot directly submit approval decisions to the intake service and cannot manufacture valid approver signatures using its own configuration.
- The agent integration probe waits for the separate approval harness to complete, then submits the exact matching request.

This is an architectural separation test, not proof of real human approval. The approval client is a deterministic test harness using publicly known Ed25519 private-key fixtures; the authority holds only registered approver public keys, and the resource holds only the issuer public key. Signature verification demonstrates asymmetric key separation, but a key-to-person identity binding is not established. The decision store is in-memory and unauthenticated beyond Docker network placement. A privileged host/container compromise, access to the admin network, or theft of test keys remains outside this test's guarantees. Production would require an authenticated identity provider and independently verified enrollment of each approver public key, protected private-key custody, durable tamper-evident decision storage, key rotation/revocation, and explicit revocation and expiry controls. The approval authority is not a trustworthy boundary if its own process or host is compromised.

The integration topology should be launched with:

```bash
docker compose up --abort-on-container-exit --exit-code-from agent_probe
docker compose down -v
```


## Ed25519 approval and capability signatures (latest prototype step)

The dynamic approval path now uses Ed25519 rather than shared HMAC secrets:

- The admin-side harness signs request-digest-bound approval decisions with fixture private keys.
- The approval authority is provisioned with approver public keys only and verifies each signature before applying the impact-tier and board quorum policy.
- The authority signs the short-lived resource capability with its issuer private key.
- The protected resource receives only the issuer public key and verifies the capability independently; it does not share an authorization secret with the authority.
- The compromised-gateway probe carries one deliberately pre-issued valid artifact but has no approver or issuer private key. It confirms that first use is accepted by design and the subsequent replay is rejected.

The fixture private keys and public keys are intentionally reproducible and are not secrets. Ed25519 proves that a signature was made by the holder of the corresponding private key; it does not prove who that holder is. This prototype still lacks real human authentication, verified identity enrollment, secure key custody, rotation/revocation, durable decision storage, durable replay state, and production-grade receipt signing. The monitor's agent/PEP/receipt evidence channel continues to use HMAC lab keys. The Docker build pins the `cryptography` dependency for the asymmetric services. The approval-decision intake remains standard-library-only and therefore does not receive the cryptographic service image.


## Independent approver identity registry (latest prototype step)

A separate `identity_registry` service now runs only on the admin network. It returns signed enrollment records containing the approver subject ID, key ID/version, public key, role (approver or board member), active/revoked status, and validity interval. The approval authority verifies the registry's Ed25519 signature, expected subject, provider marker, status, validity, key format, and role before it trusts the approver key. Board membership is derived from the verified record rather than a locally hard-coded approver list. The approval signature itself covers the key ID, preventing an untrusted key-version substitution after signing.

This is independent cryptographic verification of a **test identity registry**, not independent verification of real human identity. The registry's signing key and all approver private keys are deterministic, publicly known test fixtures. Production must replace the fixture registry with an authenticated identity provider or governed enrollment ceremony, protect registry and approver keys with independent custody, establish person-to-key binding, and implement key rotation, revocation, and durable audit. The identity-registry private key is not provisioned to the authority or gateway; the authority receives only the registry public key. The gateway receives neither identity records nor signing keys.


## Durable telemetry and missing-event timeout milestone

The live monitor now persists operation records and each received evidence event in a dedicated SQLite database. The Compose topology mounts a named `monitor_data` volume at `/data`; the database uses WAL mode, full synchronous commits, foreign keys, and an immediate transaction for each ingest. A restarted monitor can recover waiting operations, completed correlations, and active quarantine findings.

Each operation receives a configurable deadline (`MONITOR_MISSING_TIMEOUT_SECONDS`, default 10 seconds). A status request or subsequent ingest runs the timeout sweep. If the required agent, PEP, or resource evidence has not arrived by the deadline, the monitor records a durable discrepancy and quarantine finding naming the missing source(s). Invalid signatures, stale/future evidence, unexpected event states, conflicting request digests, and duplicate source events quarantine immediately. Late evidence does not erase an existing finding.

The unit suite includes restart recovery, missing-event timeout, successful three-source reconciliation, duplicate-source detection, invalid-signature rejection, and digest disagreement.

**Operational note:** `docker compose down` preserves the named monitor volume. `docker compose down -v` deliberately deletes it and therefore destroys this prototype's persisted monitor evidence. The database is single-node SQLite, not distributed consensus or a tamper-proof audit store. The HMAC evidence keys remain lab fixtures, and a status-triggered timeout sweep is not a hard real-time detector: detection occurs on the next status request or ingest. Production still requires an independent scheduler, authenticated evidence identities, external audit anchoring, distributed durable state, and a tested resource-side containment actuator.


## One-way resource-side quarantine milestone

The monitor now sends a signed, one-way quarantine command to the protected resource whenever it records a discrepancy. The resource verifies the command independently and persists a quarantine latch in its own SQLite database. While latched, the resource rejects protected writes with HTTP 423 before authorization processing. The gateway is not given the control key and cannot clear the latch. There is deliberately no network/API unquarantine operation; recovery requires out-of-band operator intervention.

The Docker integration suite now includes a quarantine probe. It submits invalidly signed evidence, requires the monitor to record a discrepancy and receive an actuator acknowledgement, then verifies that the resource itself rejects a subsequent write. This tests detection-to-enforcement rather than merely checking that an alert was emitted.

The control channel currently uses a shared HMAC lab fixture and the resource's SQLite latch is single-node. It is not a production actuator or a cryptographic identity boundary. The probe demonstrates fail-closed containment for the tested resource endpoint, not atomic cancellation of already in-flight writes, coverage of every resource route, or resistance to host/privileged-container compromise. Production requires asymmetric monitor command signing, protected key custody, durable distributed resource state, explicit resource-wide scope mapping, operator recovery workflow, and adversarial race/route-coverage tests.


## Asymmetric monitor-to-resource quarantine commands

The one-way containment channel now uses Ed25519 rather than a shared HMAC secret:

- The monitor receives the Ed25519 private signing key.
- The protected resource receives only the corresponding public verification key.
- The resource verifies the signature over the canonical command payload, including operation ID, reason, and issue time, before latching quarantine.
- The gateway is provisioned with neither key. The resource cannot forge monitor commands, and the monitor's private key is not mounted into the resource container.
- Tests reject modified payloads, invalid signatures, and commands signed by a different key; valid commands remain durable across resource restarts.

The Docker Compose fixture is deterministic and publicly known, so it demonstrates asymmetric key separation only. It is not secure key custody. Production must place the private key in a managed signing service or HSM, distribute and rotate the public verification key through an authenticated configuration channel, define key identifiers and overlap/retirement rules, and test revocation and key-compromise recovery. The monitor and resource still share a Docker host and this does not establish protection against host or privileged-container compromise. Evidence intake and resource receipts still use HMAC lab keys; this change applies specifically to monitor-to-resource quarantine commands.


## Autonomous detection of suppressed telemetry

The monitor now runs a periodic timeout sweeper in a background thread. Missing agent, PEP, or resource evidence is detected after the configured operation deadline even if no further client sends a request and nobody polls the status endpoint. A newly detected timeout finding triggers the same signed Ed25519 resource-quarantine command used for immediate discrepancies.

Configuration:
- `MONITOR_MISSING_TIMEOUT_SECONDS` controls the evidence deadline (default 10 seconds).
- `MONITOR_SWEEP_INTERVAL_SECONDS` controls the periodic sweep interval (default 1 second).

The unit tests include a no-follow-up-request experiment: one source event is ingested, the other sources are suppressed, and the background sweeper must detect the missing evidence and invoke the containment callback within the measured bound. This establishes a bounded prototype detection interval of approximately the configured timeout plus one sweep interval and execution/dispatch delay. It is not a hard real-time guarantee; scheduler delays, database contention, monitor downtime, or a failed resource-control network call can extend containment. The prototype does not yet persist containment-delivery acknowledgements/retries independently of the request path.

## Concurrent resource-instance replay test

A new concurrency test opens 12 independent `ResourceQuarantine` instances against the same SQLite database and races the same operation ID. The expected single-winner property is one committed effect and 11 replay rejections. This validates atomic arbitration for multiple processes/instances sharing one SQLite file on one host; it is not distributed consensus and does not cover independent hosts or replicated databases.


## Containment delivery outbox and retry

The monitor now persists quarantine-delivery work in a SQLite outbox alongside its discrepancy and quarantine records. Every finding creates or refreshes a pending outbox entry. The background sweeper processes pending entries on every pass, not only on the pass that first detects a timeout.

For each delivery attempt the monitor records:
- attempt count and last-attempt timestamp;
- last result (`APPLIED`, `DELIVERY_FAILED`, or `DELIVERY_UNCONFIRMED`);
- durable acknowledgement timestamp when the resource confirms the quarantine latch is active.

A failed or unconfirmed delivery remains pending and is retried on the next sweep interval. An acknowledged delivery is not retried. The outbox survives monitor process restarts while the named monitor volume is retained. Immediate request-path containment uses the same durable attempt recorder. The `/status/{operation_id}` response includes `containment_delivery` metadata so operators can distinguish a recorded finding from confirmed resource enforcement.

The integration workflow order is intentional: first a fully evidenced legitimate operation must succeed; then the compromised-gateway probe exercises a first-use pre-issued artifact that produces a resource receipt without matching agent/PEP evidence; finally the quarantine probe waits beyond the missing-evidence deadline without polling monitor status and verifies that the resource has been quarantined by the background sweeper. Running the adversarial probe first would correctly quarantine the shared resource and make the subsequent legitimate-write test fail.

The outbox provides durable at-least-once delivery attempts, not exactly-once network delivery. The resource quarantine command is idempotent at the latch, so retries are safe for this action. This remains single-host SQLite coordination; database loss, monitor/host compromise, permanent network partition, and unbounded resource unavailability remain outside the demonstrated guarantees.


## Live challenge-bound telemetry path

The Docker path now consumes challenge-bound Ed25519 attestations from all three sources. The agent, gateway/PEP, and protected resource each hold a separate private key; the monitor holds only the corresponding public keys. Each source obtains a monitor-issued one-time nonce bound to its source identity and operation ID, then signs the request digest, sequence number, nonce, and observation time. The monitor checks signature, source/operation binding, expiry, freshness, and durable per-source monotonic sequence state before passing normalized evidence to the existing durable discrepancy correlator. Internal HMAC normalization keys remain monitor-only and are not shared with the sources.

The agent probe requires the live three-source monitor state to become CONSISTENT. The resource signs its effect receipt only after the protected write is committed and reports UNKNOWN if receipt delivery fails. A fresh false agent report using its own compromised private key is still cryptographically valid, but the independent resource receipt reports the actual sink digest; a disagreement is expected to quarantine the operation. If both the resource process and its key are compromised, signatures alone cannot establish physical truth.

The challenge database is durable on the monitor data volume. The default Compose keys are deterministic public test fixtures, not secrets. This integration does not provide hardware attestation, production key custody, human identity binding, host isolation, complete mediation of every possible resource side effect, or production readiness.


## Live compromised-agent telemetry injection and pre-dispatch gate

The PEP now treats monitor reconciliation as an authorization boundary, not an informational side channel. Before contacting the protected resource, the gateway requires a monitor response in the pre-dispatch state `WAITING_FOR_EVIDENCE`, with both agent intent and PEP authorization present, no duplicate source, and no quarantine. Any discrepancy, missing evidence, malformed state, or unavailable monitor fails closed and prevents the resource call.

The isolated live Docker attack probe uses a separately approved operation. It signs a fresh false request digest with the agent fixture key, submits that intent, and then asks the gateway to execute the real approved request. The PEP signs the actual request digest. The monitor must record `EXPECTED_DIGEST_DISAGREEMENT`, the gateway must return HTTP 409 before contacting the resource, and the monitor must obtain an `APPLIED` quarantine acknowledgement. The probe also verifies that no resource receipt was emitted for the operation.

The attack runs after the shared-resource happy path and autonomous quarantine probes because the resource quarantine latch is intentionally one-way and persists for the lifetime of the Compose test volume. The compromised-agent scenario uses a separate operation ID and a second fixture approval decision. The extra Compose overlay mounts the dispatch gate into the gateway without changing the ordinary topology.

These tests demonstrate fail-closed dispatch for this specific signed false-agent / honest-PEP scenario. They do not protect against compromise of the gateway process itself, the monitor, the host, privileged containers, all source keys, or the resource process and its key together. The deterministic test keys remain public fixtures, and this remains a research prototype rather than production security assurance.


## Authenticated challenge issuance and durable source counters

The monitor no longer issues telemetry challenges to unauthenticated callers. Each challenge request is signed by the Ed25519 key assigned to the claimed source and includes a short-lived timestamp plus a one-use request nonce. The monitor verifies the signature against that source's enrolled public key, rejects stale/future requests and replayed request nonces, and applies a durable per-source request-rate limit before issuing an operation-bound challenge. Challenge-request nonce consumption, rate accounting, and challenge creation are committed in one SQLite transaction.

Agent, PEP, and resource event sequence values now come from a durable SQLite counter rather than process-monotonic clock values. The Compose test topology gives the agent and PEP separate persistent volumes; the resource counter resides on its persistent resource-state volume. Counter allocation is transactional and concurrency-tested. A process restart therefore does not reset the source sequence while its volume is retained.

New tests cover valid source authentication, cross-source key substitution, invalid signatures, stale/future requests, durable request replay rejection, per-source rate limiting, counter restart persistence, source isolation, and concurrent unique sequence allocation.

**Important operational boundary:** the SQLite counter is durable only while its source volume/database remains intact and writable. It is not hardware-protected against rollback by a privileged host or storage administrator. Production multi-host deployments must use a strongly consistent transactional counter/nonce service or TPM/HSM-backed monotonic state, and source keys must be protected and rotated. Challenge rate limiting is per source and durable on the monitor's local database; production edge protection should additionally enforce network-level quotas and availability controls.


## OIDC/KMS production-trust profile

An optional `compose.production-trust.yaml` now wires the active gateway approval call to a separate OIDC + AWS KMS authority. The identity API requires phishing-resistant OIDC claims, administrator-governed enrollment/revocation/key rotation, durable request-bound approval records, one-use consumption, and mTLS across identity, agent-to-gateway, gateway-to-authority, telemetry, and resource-control network hops. The authority signs the existing resource capability format with a KMS-held Ed25519 key; the resource verifies it with the matching out-of-band public key. No fixture approval keys are used on this profile.

See [PRODUCTION_TRUST_DEPLOYMENT.md](PRODUCTION_TRUST_DEPLOYMENT.md) for required IdP claims, KMS key/IAM configuration, mTLS certificate requirements, launch procedure, API contracts, and explicit limitations. This profile is not enabled by default. It requires real external OIDC/KMS/TLS configuration and currently retains single-node SQLite persistence; it must not be deployed as a multi-replica service until the distributed-store migration is complete.


The optional production profile includes a PostgreSQL backend and a real-PostgreSQL CI job. See `distributed_state.py` and `tests/test_distributed_state.py` for cross-process identity, approval, resource-quarantine, replay, and sequence-counter transaction coverage. The optional `compose.production-trust.local.yaml` overlay supplies a single-node PostgreSQL test instance; the core production-trust profile expects external managed PostgreSQL DSNs. Both gateway-to-authority and authority-to-identity-service calls use mutual TLS in this profile.


The production-trust profile also binds each mTLS route to a single SPIFFE URI SAN (for example, `spiffe://ztaef/agent`, `.../gateway`, `.../monitor`, `.../resource`, and `.../authority`). CA trust alone is insufficient: the gateway accepts agent identity only, the resource separates gateway writes from monitor quarantine, the monitor checks the source identity on each evidence route, and the identity API separates human approval, administrator, and authority clients.


Hardware/runtime assurance is an explicit boundary: the provider-neutral TPM/TEE quote-verification contract and PostgreSQL challenge store exist, but the default quote provider rejects all evidence. No hardware quote adapter is wired into the live execution gate; the test provider is only a contract fixture. Route-level complete mediation is enforced for the documented service endpoints using mTLS plus SPIFFE URI-SAN authorization, not for host/hypervisor/firmware side channels.
