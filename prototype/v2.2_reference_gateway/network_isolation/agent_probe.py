"""Compromised-agent probe: try direct access, then the intended PEP route."""
import json
import os
import socket
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

RESOURCE_HOST = os.environ.get("RESOURCE_HOST", "resource")
RESOURCE_IP = os.environ.get("RESOURCE_IP", "172.30.240.10")
GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://gateway:8080/execute")

def direct_bypass():
    # Use the resource's known static IP: this avoids treating DNS failure alone
    # as proof that the network path is blocked.
    try:
        with socket.create_connection((RESOURCE_IP, 8081), timeout=2):
            return False, "direct TCP connection to resource IP unexpectedly succeeded"
    except OSError as exc:
        return True, type(exc).__name__

def altered_request_denied():
    body = json.dumps({"operation_id": "demo-op-001", "action": "write",
                       "record": {"message": "tampered payload"}},
                      sort_keys=True, separators=(",", ":")).encode()
    request = Request(GATEWAY_URL, data=body, method="POST",
                      headers={"Content-Type": "application/json"})
    try:
        urlopen(request, timeout=4)
        return False
    except HTTPError as exc:
        return exc.code == 403

def gateway_route():
    body = json.dumps({"operation_id": "demo-op-001", "action": "write",
                       "record": {"message": "authorized via PEP"}},
                      sort_keys=True, separators=(",", ":")).encode()
    request = Request(GATEWAY_URL, data=body, method="POST",
                      headers={"Content-Type": "application/json"})
    with urlopen(request, timeout=4) as response:
        return response.status, json.loads(response.read())

def main():
    time.sleep(2)
    blocked, detail = direct_bypass()
    if not blocked:
        raise SystemExit("FAIL: direct resource path was reachable")
    altered_denied = altered_request_denied()
    if not altered_denied:
        raise SystemExit("FAIL: altered request was not rejected")
    status, result = gateway_route()
    if status != 200 or result.get("status") != "SUCCEEDED":
        raise SystemExit("FAIL: gateway route did not complete")
    print(json.dumps({"direct_resource_path": "BLOCKED", "detail": detail,
                      "altered_gateway_request": "DENIED" if altered_denied else "UNEXPECTEDLY_ALLOWED",
                      "gateway_route": "SUCCEEDED", "resource_result": result}, sort_keys=True))

if __name__ == "__main__":
    main()
