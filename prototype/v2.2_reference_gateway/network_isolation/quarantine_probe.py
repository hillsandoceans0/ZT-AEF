"""End-to-end probe: invalid evidence must trigger resource-side quarantine."""
import hashlib
import json
import os
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

MONITOR_URL = os.environ.get("MONITOR_URL", "http://monitor:8090")
RESOURCE_URL = os.environ.get("RESOURCE_URL", "http://resource:8081/write")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def post(url, value):
    request = Request(url, data=canonical(value), method="POST",
                      headers={"Content-Type": "application/json"})
    try:
        with urlopen(request, timeout=4) as response:
            return response.status, json.loads(response.read())
    except HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read())
        except Exception:
            return exc.code, {}


def main():
    operation_id = "quarantine-probe-" + str(int(time.time()))
    request_digest = hashlib.sha256(canonical({"probe": operation_id})).hexdigest()
    evidence = {
        "source": "agent", "event_type": "INTENT",
        "operation_id": operation_id, "request_digest": request_digest,
        "outcome": "PROPOSED", "observed_at": int(time.time()),
        "signature": "0" * 64,
    }
    status, finding = post(
        MONITOR_URL + "/agent-intent",
        {"evidence": evidence, "expected_digest": request_digest},
    )
    if status != 200 or finding.get("state") != "DISCREPANCY":
        raise SystemExit("FAIL: monitor did not record invalid evidence")
    if finding.get("containment") != "APPLIED":
        raise SystemExit("FAIL: resource quarantine was not acknowledged")

    status, denied = post(RESOURCE_URL, {})
    if status != 423 or denied.get("error") != "resource quarantined":
        raise SystemExit(f"FAIL: protected resource did not enforce quarantine (HTTP {status})")
    print(json.dumps({
        "invalid_evidence": "DETECTED",
        "monitor_finding": finding.get("reason"),
        "resource_quarantine": finding.get("containment"),
        "subsequent_resource_operation": "DENIED",
        "http_status": status,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
