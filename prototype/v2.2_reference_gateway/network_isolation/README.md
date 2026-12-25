# Network-path isolation probe (research demonstration)

This Docker Compose experiment separates the agent and protected resource into different networks:

- `agent_probe` can reach the gateway on `agent_net`.
- `resource` is attached only to `resource_net`, which is marked internal.
- `gateway` is the only service attached to both networks.
- The resource accepts writes only when it receives the PEP identity secret. That secret is provided to the gateway and resource, **not** to the agent.
- The agent probe first attempts a direct TCP connection to the resource and expects it to fail; it then exercises the gateway route.

The operator-approval value is deliberately a fixed demonstration secret shared with the probe so this test can exercise the happy path. This is **not** an independent human-approval workflow and must not be treated as one. The approval and gateway HMAC/quorum semantics remain covered separately by the reference-gateway unit tests.

## Run

From this directory:

```bash
docker compose up --abort-on-container-exit --exit-code-from agent_probe
docker compose down -v
```

A successful probe reports `direct_resource_path: BLOCKED` and `gateway_route: SUCCEEDED`.

## Security interpretation

This demonstrates one container-network topology and one direct TCP bypass attempt. It does not prove that all bypass paths are closed. It does not test host networking, privileged containers, Docker daemon access, kernel escape, alternate interfaces, DNS rebinding, cloud metadata, host-mounted sockets, compromised gateway/resource images, or infrastructure administrator access. Production requires network policy outside the agent's control, least-privilege service identities, secret isolation, image provenance, hardened runtime, and tests against every deployed resource route.

This is a topology experiment, not a production security certification.
