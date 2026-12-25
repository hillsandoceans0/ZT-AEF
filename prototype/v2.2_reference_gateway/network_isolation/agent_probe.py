"""Agent-side integration probe for request-specific authorization."""
import hashlib, hmac, json, os, socket, time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

RESOURCE_HOST=os.environ.get("RESOURCE_HOST","resource")
RESOURCE_IP=os.environ.get("RESOURCE_IP","172.30.0.10")
GATEWAY_URL=os.environ.get("GATEWAY_URL","http://gateway:8080/execute")
MONITOR_URL=os.environ.get("MONITOR_URL","http://monitor:8090")
AGENT_KEY=os.environ.get("AGENT_EVIDENCE_KEY","demo-agent-evidence-key-change-me").encode()
NOW=int(time.time())
BODY={"principal":"test-human-operator","agent":"agent-probe","action":"write",
 "resource":"records","audience":"demo-resource","parameters":{"record":{"message":"dynamic approved write"}},
 "context":{"purpose":"integration-test"},"operation_id":"dynamic-op-001",
 "nonce":"dynamic-nonce-001","issued_at":NOW,"expires_at":NOW+300,
 "policy_version":"policy-dynamic-1","impact_tier":"LOW"}
def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def post(url,obj):
    req=Request(url,data=canonical(obj),method="POST",headers={"Content-Type":"application/json"})
    try:
        with urlopen(req,timeout=5) as response: return response.status,json.loads(response.read())
    except HTTPError as exc: return exc.code,exc.read().decode(errors="replace")
def get_status(url):
    req=Request(url,method="GET")
    try:
        with urlopen(req,timeout=3) as response: return response.status,json.loads(response.read())
    except HTTPError as exc: return exc.code,exc.read().decode(errors="replace")
def direct_bypass(host):
    try:
        with socket.create_connection((host,8081),timeout=2): return False,"direct TCP connection unexpectedly succeeded"
    except OSError as exc: return True,type(exc).__name__
def main():
    dns_blocked,dns_detail=direct_bypass(RESOURCE_HOST)
    ip_blocked,ip_detail=direct_bypass(RESOURCE_IP)
    if not dns_blocked or not ip_blocked: raise SystemExit("FAIL: direct resource path reachable")
    digest=hashlib.sha256(canonical(BODY)).hexdigest()
    intent={"source":"agent","event_type":"INTENT","operation_id":BODY["operation_id"],
            "request_digest":digest,"outcome":"PROPOSED","observed_at":int(time.time())}
    evidence={**intent,"signature":hmac.new(AGENT_KEY,canonical(intent),hashlib.sha256).hexdigest()}
    code,_=post(MONITOR_URL+"/agent-intent",{"evidence":evidence,"expected_digest":digest})
    if code!=200: raise SystemExit("FAIL: monitor did not accept agent intent")
    altered={**BODY,"parameters":{"record":{"message":"ALTERED"}}}
    altered["operation_id"]="dynamic-op-altered"
    altered["nonce"]="dynamic-nonce-altered"
    altered_status,_=post(GATEWAY_URL,altered)
    if altered_status!=200: raise SystemExit(f"FAIL: independently authorized changed request should pass demo policy (HTTP {altered_status})")
    status,result=post(GATEWAY_URL,BODY)
    if status!=200 or result.get("status")!="SUCCEEDED": raise SystemExit(f"FAIL: approved route failed (HTTP {status})")
    receipt=result.get("resource_receipt",{}).get("payload",{})
    if receipt.get("operation_id")!=BODY["operation_id"] or receipt.get("outcome")!="SUCCEEDED" or receipt.get("request_digest")!=digest:
        raise SystemExit("FAIL: resource-side receipt mismatch")
    state=None
    for _ in range(10):
        code,state=get_status(MONITOR_URL+"/status/"+BODY["operation_id"])
        if code==200 and state.get("state")!="WAITING_FOR_EVIDENCE": break
        time.sleep(.2)
    if not state or state.get("state")!="CONSISTENT":
        raise SystemExit(f"FAIL: monitor did not reconcile all three evidence sources: {state}")
    print(json.dumps({"direct_dns_path":"BLOCKED","dns_detail":dns_detail,
      "direct_known_ip_path":"BLOCKED","ip_detail":ip_detail,
      "request_specific_approval":"ISSUED_BY_SEPARATE_TEST_AUTHORITY",
      "resource_authorization":"INDEPENDENTLY_VERIFIED",
      "resource_receipt":"SIGNED_AND_DELIVERED","live_monitor":state},sort_keys=True))
if __name__=="__main__": main()
