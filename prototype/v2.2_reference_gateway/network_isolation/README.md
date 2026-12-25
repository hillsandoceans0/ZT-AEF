# Network isolation and resource-side authorization probe

The Docker Compose experiment separates the agent and protected resource into different networks. The agent can reach the gateway; the resource is attached only to an internal resource network; the gateway is the only service attached to both.

The protected resource now independently verifies a pre-issued, audience-bound authorization artifact against a key supplied only to the resource container. The gateway carries the artifact but does not receive the verification key. The resource validates issuer, audience, expiry, policy version, operation ID, and the canonical digest of the exact request. It rejects missing, forged, stale, replayed, or request-mismatched authorization. On success it returns a signed demonstration receipt with operation ID, request digest, outcome, observation time, and an in-process sequence number.

The agent probe attempts direct TCP connections using both the resource DNS name and known static IP; both must fail. It then submits a modified request, which the gateway rejects, followed by the exact fixture, which the resource independently authorizes and accepts.

## Run

```bash
docker compose up --abort-on-container-exit --exit-code-from agent_probe
docker compose down -v
```

## Security interpretation and limitations

This is a research demonstration, not a production signing system. HMAC keys and the pre-issued artifact are fixtures. The gateway cannot mint an artifact for changed request content using only its held fixture, but a compromised gateway can replay the static artifact until the resource consumes its operation ID. Resource replay state and receipt sequence are in-memory and single-process; the receipt is not durable audit or non-repudiation. The experiment does not prove host-level isolation, complete mediation, distributed replay safety, key custody, or resistance to privileged-container/host compromise. Production requires asymmetric signatures or managed authorization, independent key custody and rotation, durable atomic replay/idempotency at the sink, authenticated resource receipts, and adversarial tests against every real resource route.
