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

This is a research demonstration, not a production signing system. HMAC keys and the pre-issued artifact are fixtures. The gateway cannot mint an artifact for changed request content using only its held fixture, but a compromised gateway can replay the static artifact until the resource consumes its operation ID. Resource replay state and receipt sequence are in-memory and single-process; the receipt is not durable audit or non-repudiation. The experiment does not prove host-level isolation, complete mediation, distributed replay safety, key custody, or resistance to privileged-container/host compromise. Production requires asymmetric signatures or managed authorization, independent key custody and rotation, durable atomic replay/idempotency at the sink, authenticated resource receipts, and adversarial tests against every real resource route.


## Compromised-gateway and live-monitor probes

The Compose topology now includes a separate adversarial probe attached to the resource network, representing a compromised gateway process with network reachability but without the resource authorization key. It verifies that missing authorization, a forged signature, and a request changed after authorization are rejected. It then exercises one pre-issued exact-request artifact once and confirms that the second use is rejected as a replay. The test fixture's one authorized use is deliberately isolated from the ordinary agent operation.

A live monitor service now receives three independently signed event types: agent intent, PEP authorization, and the resource's signed effect receipt. It correlates them by operation ID and exact request digest, then exposes a status endpoint. The agent probe succeeds only if the monitor reconciles the three sources as consistent. If the PEP cannot record its authorization event, it does not dispatch the resource request. If the resource cannot deliver its post-effect receipt, it reports an unresolved/UNKNOWN outcome rather than a clean success.

Run from this directory:

```bash
docker compose up --abort-on-container-exit --exit-code-from agent_probe
docker compose down -v
```

The attack probe is a separate container with the same resource-network reachability as the gateway, not a process-level compromise of the gateway container. The live monitor is an in-memory demonstration service: events are not durably persisted, HMAC verification keys are shared lab fixtures, no active resource quarantine/revocation is wired to findings, and the monitor itself is not hardened against host or privileged-container compromise. A consistent triplet demonstrates correlation for this tested operation; it does not establish complete telemetry coverage, continuous monitoring, bounded detection latency for missing events, or production containment.
