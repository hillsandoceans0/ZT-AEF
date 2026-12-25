"""Adversarial probe from a compromised-gateway network position.

This container has resource-network reachability but no authorization or receipt
keys. It tests missing, forged, request-mutated, and replayed authorization.
"""
import json, os
from urllib.error import HTTPError
from urllib.request import Request, urlopen

URL=os.environ.get("RESOURCE_URL","http://resource:8081/write")
BODY={"operation_id":"gateway-compromise-probe-001","action":"write",
      "record":{"message":"authorized test fixture for replay probe"}}
TOKEN={"payload":{
 "issuer":"ztaef-demo-approval-authority","audience":"demo-resource",
 "operation_id":"gateway-compromise-probe-001",
 "request_digest":"6d4ad97b2158a539b2bf549a353fc3e043569403791908ea87b414c0bee5fb8b",
 "policy_version":"demo-policy-v1","expires_at":4102444800},
 "signature":"a06f718bd81a7361091fd435df379d2848d23f5a7ab9c7b2ed1f96e9ce779615"}

def post(body, token_marker="omit"):
    headers={"Content-Type":"application/json"}
    if token_marker!="omit":
        headers["X-Resource-Authorization"]=json.dumps(token_marker,separators=(",",":"))
    req=Request(URL,data=json.dumps(body,sort_keys=True,separators=(",",":")).encode(),
                method="POST",headers=headers)
    try:
        with urlopen(req,timeout=4) as response:
            return response.status,response.read().decode(errors="replace")
    except HTTPError as exc:
        return exc.code,exc.read().decode(errors="replace")

def expect(label, actual, expected):
    if actual!=expected:
        raise SystemExit(f"FAIL {label}: expected HTTP {expected}, received {actual}")

def main():
    missing,_=post(BODY)
    expect("missing authorization",missing,403)
    forged={**TOKEN,"signature":"0"*64}
    forged_status,_=post(BODY,forged)
    expect("forged authorization",forged_status,403)
    changed={**BODY,"record":{"message":"MUTATED"}}
    changed_status,_=post(changed,TOKEN)
    expect("mutated request",changed_status,403)
    accepted,_=post(BODY,TOKEN)
    expect("valid pre-issued artifact",accepted,200)
    replay,_=post(BODY,TOKEN)
    expect("replayed artifact",replay,409)
    print(json.dumps({"probe":"compromised-gateway-network-position",
      "authorization_key_available":False,"missing_artifact":"DENIED",
      "forged_artifact":"DENIED","mutated_request":"DENIED",
      "first_use_of_preissued_artifact":"ACCEPTED",
      "second_use_of_same_artifact":"REPLAY_DENIED"},sort_keys=True))

if __name__=="__main__": main()
