"""Separate admin-side approval harness with fixture-only Ed25519 identities.

These keys are deliberately public deterministic fixtures. This is not a human
approval UI or proof of real-world identity.
"""
import json, os, time
from urllib.request import Request, urlopen
from dynamic_approval import digest, sign_approval

URL=os.environ.get("DECISION_URL","http://approval_decisions:8092/submit")
PRIVATE_KEYS={
    "alice": bytes.fromhex("1f"*32),
    "bob": bytes.fromhex("2a"*32),
    "carol": bytes.fromhex("3b"*32),
}
REQUEST={"principal":"test-human-operator","agent":"agent-probe","action":"write",
 "resource":"records","audience":"demo-resource",
 "parameters":{"record":{"message":"dynamic approved write"}},
 "context":{"purpose":"integration-test"},"operation_id":"dynamic-op-001",
 "nonce":"dynamic-nonce-001","issued_at":1900000000,"expires_at":2200000000,
 "policy_version":"policy-dynamic-1","impact_tier":"LOW"}
COMPROMISED_AGENT_REQUEST={**REQUEST,"operation_id":"compromised-agent-op-001",
 "nonce":"compromised-agent-nonce-001"}

def submit(request, now):
    approvals=[]
    for approver in ("alice",):
        item=sign_approval(approver,request,PRIVATE_KEYS[approver],now=now,ttl=300,key_id=approver+"-v1")
        approvals.append({**item.payload(),"signature":item.signature})
    payload={"request":request,"approvals":approvals}
    req=Request(URL,data=json.dumps(payload,sort_keys=True,separators=(",",":")).encode(),
                method="POST",headers={"Content-Type":"application/json"})
    with urlopen(req,timeout=5) as response:
        result=json.loads(response.read())
        if response.status!=201 or not result.get("stored"):
            raise SystemExit("FAIL: independent approval decision was not stored")
    return digest(request)

def main():
    now=int(time.time())
    digests=[submit(request,now) for request in (REQUEST,COMPROMISED_AGENT_REQUEST)]
    print(json.dumps({"approval_harness":"SEPARATE_ADMIN_NETWORK",
      "signature_scheme":"Ed25519","simulated_approver_ids":["alice"],
      "request_digests":digests,"decision_submission":"STORED"},sort_keys=True))
if __name__=="__main__": main()
