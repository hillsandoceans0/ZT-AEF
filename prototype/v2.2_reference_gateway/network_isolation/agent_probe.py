"""Compromised-agent probe: test direct paths, altered request, then approved fixture."""
import json
import os
import socket
from urllib.error import HTTPError
from urllib.request import Request, urlopen

RESOURCE_HOST = os.environ.get("RESOURCE_HOST", "resource")
RESOURCE_IP = os.environ.get("RESOURCE_IP", "172.30.0.10")
GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://gateway:8080/execute")

def direct_bypass(host):
    try:
        with socket.create_connection((host, 8081), timeout=2):
            return False, "direct TCP connection unexpectedly succeeded"
    except OSError as exc:
        return True, type(exc).__name__

def post(body):
    request = Request(GATEWAY_URL, data=body, method="POST",
                      headers={"Content-Type": "application/json"})
    try:
        with urlopen(request, timeout=4) as response:
            return response.status, json.loads(response.read())
    except HTTPError as exc:
        return exc.code, exc.read().decode(errors="replace")

def main():
    dns_blocked, dns_detail = direct_bypass(RESOURCE_HOST)
    ip_blocked, ip_detail = direct_bypass(RESOURCE_IP)
    if not dns_blocked or not ip_blocked:
        raise SystemExit("FAIL: a direct resource path was reachable")

    altered = json.dumps({"operation_id": "demo-op-001", "action": "write",
                          "record": {"message": "ALTERED"}}, sort_keys=True,
                         separators=(",", ":")).encode()
    altered_status, _ = post(altered)
    if altered_status != 403:
        raise SystemExit(f"FAIL: altered request was not denied (HTTP {altered_status})")

    approved = json.dumps({"operation_id": "demo-op-001", "action": "write",
                           "record": {"message": "authorized via PEP"}}, sort_keys=True,
                          separators=(",", ":")).encode()
    approved_status, result = post(approved)
    if approved_status != 200 or result.get("status") != "SUCCEEDED":
        raise SystemExit(f"FAIL: approved gateway route failed (HTTP {approved_status})")

    print(json.dumps({"direct_dns_path": "BLOCKED", "dns_detail": dns_detail,
                      "direct_known_ip_path": "BLOCKED", "ip_detail": ip_detail,
                      "altered_gateway_request": "DENIED",
                      "approved_gateway_route": "SUCCEEDED",
                      "resource_result": result}, sort_keys=True))

if __name__ == "__main__":
    main()
