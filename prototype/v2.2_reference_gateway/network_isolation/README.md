# Network-path isolation probe (research demonstration)

This Docker Compose experiment separates the agent and protected resource into different networks:

- `agent_probe` can reach the gateway on `agent_net`.
- `resource` is attached only to `resource_net`, which is marked internal.
- `gateway` is the only service attached to both networks.
- The resource accepts writes only when it receives the PEP identity secret. That secret is provided to the gateway and resource, **not** to the agent.
- The agent probe attempts direct TCP connections using both the resource DNS name and a known static resource IP; both must fail. It then submits a modified request, which must be rejected, followed by the exact fixed test fixture, which must succeed.

The gateway accepts only one exact, fixed request fixture and consumes its operation ID once. The fixture represents an out-of-band pre-approved test vector; it is **not** a live human-approval workflow. The approval and gateway HMAC/quorum semantics remain covered separately by the reference-gateway unit tests. The agent receives neither the resource identity secret nor any approval secret.

## Run

From this directory:

```bash
docker compose up --abort-on-container-exit --exit-code-from agent_probe
docker compose down -v
```

A successful probe reports `direct_dns_path: BLOCKED`, `direct_known_ip_path: BLOCKED`, `altered_gateway_request: DENIED`, and `approved_gateway_route: SUCCEEDED`.

## Security interpretation

This demonstrates one container-network topology and one direct TCP bypass attempt. It does not prove that all bypass paths are closed. It does not test host networking, privileged containers, Docker daemon access, kernel escape, alternate interfaces, DNS rebinding, cloud metadata, host-mounted sockets, compromised gateway/resource images, or infrastructure administrator access. Production requires network policy outside the agent's control, least-privilege service identities, secret isolation, image provenance, hardened runtime, and tests against every deployed resource route.

This is a topology experiment, not a production security certification.
