"""Adversarial resource probe using a deliberately pre-issued Ed25519 artifact.

The probe has no authorization or approver private key. A valid first-use
artifact is accepted by design; subsequent replay is rejected.
"""
import json, os
from urllib.error import HTTPError
from urllib.request import Request, urlopen

URL=os.environ.get("RESOURCE_URL","http://resource:8081/write")
BODY={"principal":"test-human-operator","agent":"compromised-gateway-probe",
 "action":"write","resource":"records","audience":"demo-resource",
 "parameters":{"record":{"message":"pre-issued token replay test"}},
 "context":{"purpose":"adversarial-test"},
 "operation_id":"gateway-compromise-op-001","nonce":"gateway-compromise-nonce-001",
 "issued_at":1760000000,"expires_at":4102444800,
 "policy_version":"policy-dynamic-1","impact_tier":"LOW"}
TOKEN={"payload":{
 "issuer":"ztaef-demo-approval-authority","audience":"demo-resource",
 "operation_id":"gateway-compromise-op-001",
 "request_digest":"7be9ca1806a519afba8a3e258117a2f9d3aad613876cee2eaec0fe373f346486",
 "policy_version":"policy-dynamic-1","approver_ids":["alice"],
 "issued_at":1760000000,"expires_at":4102444800},
 "signature":"vAytUQtkjk+s0VYYJCb4FDLhEJPsYL5Y2tQeDwy19gV5Za+Esx39RFcPJD1ALpCbVaXCFl1ueY0oi3nTkEnhCQ=="}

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
def expect(label,actual,expected):
    if actual!=expected: raise SystemExit(f"FAIL {label}: expected HTTP {expected}, received {actual}")
def main():
    missing,_=post(BODY); expect("missing authorization",missing,403)
    forged={**TOKEN,"signature":"A"*88}
    forged_status,_=post(BODY,forged); expect("forged authorization",forged_status,403)
    changed={**BODY,"parameters":{"record":{"message":"MUTATED"}}}
    changed_status,_=post(changed,TOKEN); expect("mutated request",changed_status,403)
    wrong_audience={**TOKEN,"payload":{**TOKEN["payload"],"audience":"other-resource"}}
    audience_status,_=post(BODY,wrong_audience); expect("wrong audience",audience_status,403)
    accepted,_=post(BODY,TOKEN); expect("pre-issued valid artifact",accepted,200)
    replay,_=post(BODY,TOKEN); expect("replayed artifact",replay,409)
    print(json.dumps({"probe":"compromised-gateway-network-position",
      "authorization_private_key_available":False,"approver_private_keys_available":False,
      "missing_artifact":"DENIED","forged_artifact":"DENIED",
      "mutated_request":"DENIED","wrong_audience":"DENIED",
      "first_use_of_preissued_artifact":"ACCEPTED_BY_DESIGN",
      "second_use_of_same_artifact":"REPLAY_DENIED"},sort_keys=True))
if __name__=="__main__": main()
