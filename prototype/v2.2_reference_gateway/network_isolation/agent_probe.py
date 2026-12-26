"""Agent integration probe using its own challenge-bound Ed25519 identity."""
import hashlib,json,os,socket,ssl,time
from urllib.error import HTTPError
from urllib.request import Request,urlopen
from telemetry_attestation import load_private_key,sign_attested_event,sign_challenge_request,sequence_for_source
MON=os.environ.get("MONITOR_URL","http://monitor:8090");GW=os.environ.get("GATEWAY_URL","http://gateway:8080/execute")
KEY=load_private_key(os.environ["AGENT_TELEMETRY_PRIVATE_KEY"]);SEQUENCE=sequence_for_source("agent",os.environ.get("TELEMETRY_SEQUENCE_DB","/sequence/agent.sqlite3"))
MONITOR_TLS=None
GATEWAY_TLS=None
if GW.startswith("https://"):
 GATEWAY_TLS=ssl.create_default_context(cafile=os.environ["GATEWAY_TLS_CA_FILE"])
 GATEWAY_TLS.load_cert_chain(os.environ["GATEWAY_TLS_CLIENT_CERT_FILE"],os.environ["GATEWAY_TLS_CLIENT_KEY_FILE"])
if MON.startswith("https://"):
 MONITOR_TLS=ssl.create_default_context(cafile=os.environ["MONITOR_TLS_CA_FILE"])
 MONITOR_TLS.load_cert_chain(os.environ["MONITOR_TLS_CLIENT_CERT_FILE"],os.environ["MONITOR_TLS_CLIENT_KEY_FILE"])
MONITOR_TLS=None
GATEWAY_TLS=None
if GW.startswith("https://"):
 GATEWAY_TLS=ssl.create_default_context(cafile=os.environ["GATEWAY_TLS_CA_FILE"])
 GATEWAY_TLS.load_cert_chain(os.environ["GATEWAY_TLS_CLIENT_CERT_FILE"],os.environ["GATEWAY_TLS_CLIENT_KEY_FILE"])
if MON.startswith("https://"):
 MONITOR_TLS=ssl.create_default_context(cafile=os.environ["MONITOR_TLS_CA_FILE"])
 MONITOR_TLS.load_cert_chain(os.environ["MONITOR_TLS_CLIENT_CERT_FILE"],os.environ["MONITOR_TLS_CLIENT_KEY_FILE"])
BODY={"principal":"test-human-operator","agent":"agent-probe","action":"write","resource":"records","audience":"demo-resource","parameters":{"record":{"message":"dynamic approved write"}},"context":{"purpose":"integration-test"},"operation_id":"dynamic-op-001","nonce":"dynamic-nonce-001","issued_at":1900000000,"expires_at":2200000000,"policy_version":"policy-dynamic-1","impact_tier":"LOW"}
def canon(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def post(url,obj):
 req=Request(url,data=canon(obj),method="POST",headers={"Content-Type":"application/json"})
 try:
  with urlopen(req,timeout=5,context=MONITOR_TLS if url.startswith(MON) else (GATEWAY_TLS if url.startswith(GW) else None)) as r:return r.status,json.loads(r.read())
 except HTTPError as e:return e.code,e.read().decode(errors="replace")
def blocked(host):
 try:socket.create_connection((host,8081),timeout=2);return False
 except OSError:return True
def main():
 if not blocked(os.environ.get("RESOURCE_HOST","resource")) or not blocked(os.environ.get("RESOURCE_IP","172.30.0.10")):raise SystemExit("direct resource path reachable")
 digest=hashlib.sha256(canon(BODY)).hexdigest();code,ch=post(MON+"/telemetry-challenge",sign_challenge_request(KEY,source="agent",operation_id=BODY["operation_id"]))
 if code!=200:raise SystemExit("agent challenge issuance failed")
 att=sign_attested_event(KEY,source="agent",operation_id=BODY["operation_id"],request_digest=digest,sequence_number=SEQUENCE.next(),nonce=ch["nonce"],observed_at=int(time.time()))
 code,_=post(MON+"/agent-intent",{"attestation":att,"expected_digest":digest})
 if code!=200:raise SystemExit("agent attestation rejected")
 code,result=post(GW,BODY)
 if code!=200 or result.get("status")!="SUCCEEDED":raise SystemExit(f"approved operation failed: {code} {result}")
 receipt=result.get("resource_receipt",{}).get("payload",{})
 if receipt.get("operation_id")!=BODY["operation_id"] or receipt.get("request_digest")!=digest:raise SystemExit("resource receipt mismatch")
 req=Request(MON+"/status/"+BODY["operation_id"])
 with urlopen(req,timeout=3,context=MONITOR_TLS) as r:state=json.loads(r.read())
 if state.get("state")!="CONSISTENT":raise SystemExit(f"three-source reconciliation failed: {state}")
 print(json.dumps({"direct_dns_and_ip_paths":"BLOCKED","agent_pep_resource":"ED25519_CHALLENGE_BOUND","monitor_state":state},sort_keys=True))
if __name__=="__main__":main()
