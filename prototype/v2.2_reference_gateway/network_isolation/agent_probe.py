"""Compromised-agent probe: direct paths, mutation denial, and resource receipt."""
import json, os, socket
from urllib.error import HTTPError
from urllib.request import Request, urlopen
RESOURCE_HOST=os.environ.get("RESOURCE_HOST","resource")
RESOURCE_IP=os.environ.get("RESOURCE_IP","172.30.0.10")
GATEWAY_URL=os.environ.get("GATEWAY_URL","http://gateway:8080/execute")
def direct_bypass(host):
    try:
        with socket.create_connection((host,8081),timeout=2): return False,"direct TCP connection unexpectedly succeeded"
    except OSError as exc: return True,type(exc).__name__
def post(body):
    req=Request(GATEWAY_URL,data=body,method="POST",headers={"Content-Type":"application/json"})
    try:
        with urlopen(req,timeout=4) as response: return response.status,json.loads(response.read())
    except HTTPError as exc: return exc.code,exc.read().decode(errors="replace")
def main():
    dns_blocked,dns_detail=direct_bypass(RESOURCE_HOST); ip_blocked,ip_detail=direct_bypass(RESOURCE_IP)
    if not dns_blocked or not ip_blocked: raise SystemExit("FAIL: direct resource path reachable")
    altered=json.dumps({"operation_id":"demo-op-001","action":"write","record":{"message":"ALTERED"}},sort_keys=True,separators=(",",":")).encode()
    altered_status,_=post(altered)
    if altered_status!=403: raise SystemExit(f"FAIL: altered request not denied (HTTP {altered_status})")
    approved=json.dumps({"operation_id":"demo-op-001","action":"write","record":{"message":"authorized via PEP"}},sort_keys=True,separators=(",",":")).encode()
    status,result=post(approved)
    if status!=200 or result.get("status")!="SUCCEEDED": raise SystemExit(f"FAIL: approved route failed (HTTP {status})")
    receipt=result.get("resource_receipt",{}).get("payload",{})
    if receipt.get("operation_id")!="demo-op-001" or receipt.get("outcome")!="SUCCEEDED" or receipt.get("request_digest")!="63759d58a289a33e495d53e94dd0d50b57f910099a3e7a97329c206c557daf4f":
        raise SystemExit("FAIL: resource-side receipt mismatch")
    print(json.dumps({"direct_dns_path":"BLOCKED","dns_detail":dns_detail,"direct_known_ip_path":"BLOCKED","ip_detail":ip_detail,"altered_gateway_request":"DENIED","resource_authorization":"VERIFIED","resource_receipt":receipt},sort_keys=True))
if __name__=="__main__": main()
