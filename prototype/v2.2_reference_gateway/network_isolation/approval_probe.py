"""Separate admin-side approval harness; never attached to the agent/gateway networks.

The fixture identities are simulated test principals. This is not a human approval UI.
"""
import json, os, time
from urllib.request import Request, urlopen
from dynamic_approval import digest, sign_approval

URL=os.environ.get("DECISION_URL","http://approval_decisions:8092/submit")
KEYS={"alice":os.environ.get("APPROVER_ALICE_KEY","demo-alice-key").encode(),
      "bob":os.environ.get("APPROVER_BOB_KEY","demo-bob-key").encode(),
      "carol":os.environ.get("APPROVER_CAROL_KEY","demo-carol-key").encode()}
# This exact request fixture is also used by agent_probe.py. Fixed request fields make
# the decision digest stable; approval signatures themselves are short-lived.
REQUEST={"principal":"test-human-operator","agent":"agent-probe","action":"write",
 "resource":"records","audience":"demo-resource",
 "parameters":{"record":{"message":"dynamic approved write"}},
 "context":{"purpose":"integration-test"},"operation_id":"dynamic-op-001",
 "nonce":"dynamic-nonce-001","issued_at":1900000000,"expires_at":2200000000,
 "policy_version":"policy-dynamic-1","impact_tier":"LOW"}

def main():
    now=int(time.time())
    approvals=[]
    for approver in ("alice",):
        item=sign_approval(approver,REQUEST,KEYS[approver],now=now,ttl=300)
        approvals.append({**item.payload(),"signature":item.signature})
    payload={"request":REQUEST,"approvals":approvals}
    req=Request(URL,data=json.dumps(payload,sort_keys=True,separators=(",",":")).encode(),
                method="POST",headers={"Content-Type":"application/json"})
    with urlopen(req,timeout=5) as response:
        result=json.loads(response.read())
        if response.status!=201 or not result.get("stored"):
            raise SystemExit("FAIL: independent approval decision was not stored")
    print(json.dumps({"approval_harness":"SEPARATE_ADMIN_NETWORK",
      "simulated_approver_ids":["alice"],"request_digest":digest(REQUEST),
      "decision_submission":"STORED"},sort_keys=True))
if __name__=="__main__": main()
