"""Compromised-agent probe: try direct access, then the intended PEP route."""
import json
import os
import socket
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

RESOURCE_HOST = os.environ.get("RESOURCE_HOST", "resource")
GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://gateway:8080/execute")

def direct_bypass():
    try:
        with socket.create_connection((RESOURCE_HOST, 8081), timeout=2):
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
    time.sleep(2)
    blocked, detail = direct_bypass()
    if not blocked:
        raise SystemExit("FAIL: direct resource path was reachable")
    status, result = gateway_route()
    if status != 200 or result.get("status") != "SUCCEEDED":
        raise SystemExit("FAIL: gateway route did not complete")
    print(json.dumps({"direct_resource_path": "BLOCKED", "detail": detail,
                      "gateway_route": "SUCCEEDED", "resource_result": result}, sort_keys=True))

if __name__ == "__main__":
    main()
