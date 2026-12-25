"""Compromised-agent probe: try direct DNS/IP paths, then the intended PEP route."""
import json
import os
import socket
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

def gateway_route():
    body = json.dumps({"operation_id": "demo-op-001", "action": "write",
                       "record": {"message": "authorized via PEP"}}).encode()
    request = Request(GATEWAY_URL, data=body, method="POST",
                      headers={"Content-Type": "application/json",
                               "X-Demo-Operator-Approval": os.environ["DEMO_OPERATOR_APPROVAL"]})
    with urlopen(request, timeout=4) as response:
        return response.status, json.loads(response.read())

def main():
    dns_blocked, dns_detail = direct_bypass(RESOURCE_HOST)
    ip_blocked, ip_detail = direct_bypass(RESOURCE_IP)
    if not dns_blocked or not ip_blocked:
        raise SystemExit("FAIL: a direct resource path was reachable")
    status, result = gateway_route()
    if status != 200 or result.get("status") != "SUCCEEDED":
        raise SystemExit("FAIL: gateway route did not complete")
    print(json.dumps({"direct_dns_path": "BLOCKED", "dns_detail": dns_detail,
                      "direct_known_ip_path": "BLOCKED", "ip_detail": ip_detail,
                      "gateway_route": "SUCCEEDED", "resource_result": result}, sort_keys=True))

if __name__ == "__main__":
    main()
