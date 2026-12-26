"""Verify autonomous quarantine after resource-effect telemetry lacks intent/PEP."""
import json
import os
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

RESOURCE_URL = os.environ.get("RESOURCE_URL", "http://resource:8081/write")
MISSING_TIMEOUT = int(os.environ.get("MONITOR_MISSING_TIMEOUT_SECONDS", "10"))
EXPECTED_OPERATION = os.environ.get(
    "EXPECTED_UNCORRELATED_OPERATION", "gateway-compromise-op-001"
)


def post(url, value):
    request = Request(
        url,
        data=json.dumps(value, sort_keys=True, separators=(",", ":")).encode(),
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urlopen(request, timeout=4) as response:
            return response.status, json.loads(response.read())
    except HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read())
        except Exception:
            return exc.code, {}


def main():
    # No monitor status endpoint is polled here. We wait past the evidence
    # deadline so only the autonomous background sweeper can initiate quarantine.
    wait_seconds = MISSING_TIMEOUT + 2
    time.sleep(wait_seconds)

    status, denied = post(RESOURCE_URL, {})
    if status != 423 or denied.get("error") != "resource quarantined":
        raise SystemExit(
            "FAIL: missing telemetry did not autonomously quarantine resource "
            f"(HTTP {status}, response={denied})"
        )
    if denied.get("operation_id") != EXPECTED_OPERATION:
        raise SystemExit(
            "FAIL: quarantine was not linked to the uncorrelated resource receipt "
            f"(expected {EXPECTED_OPERATION}, received {denied.get('operation_id')})"
        )
    print(json.dumps({
        "probe": "autonomous-missing-evidence-containment",
        "uncorrelated_resource_operation": EXPECTED_OPERATION,
        "waited_seconds": wait_seconds,
        "monitor_status_endpoint_polled": False,
        "resource_quarantine": "ACTIVE",
        "subsequent_resource_operation": "DENIED",
        "http_status": status,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
