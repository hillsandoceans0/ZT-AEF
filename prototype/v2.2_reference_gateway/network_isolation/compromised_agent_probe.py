"""Live HTTP probe: a compromised agent signs a fresh but false intent digest.

The independent PEP sees the actual approved request. The gateway must reject
dispatch before contacting the protected resource, and the monitor must record
the cross-source disagreement and acknowledge resource containment.
"""
import hashlib,json,os,ssl,time
from urllib.error import HTTPError
from urllib.request import Request,urlopen
from telemetry_attestation import load_private_key,sign_attested_event,sign_challenge_request,sequence_for_source

MON=os.environ.get("MONITOR_URL","http://monitor:8090")
GW=os.environ.get("GATEWAY_URL","http://gateway:8080/execute")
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
BODY={"principal":"test-human-operator","agent":"agent-probe","action":"write",
 "resource":"records","audience":"demo-resource",
 "parameters":{"record":{"message":"dynamic approved write"}},
 "context":{"purpose":"integration-test"},"operation_id":"compromised-agent-op-001",
 "nonce":"compromised-agent-nonce-001","issued_at":1900000000,"expires_at":2200000000,
 "policy_version":"policy-dynamic-1","impact_tier":"LOW"}

def canon(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def post(url,obj):
 req=Request(url,data=canon(obj),method="POST",headers={"Content-Type":"application/json"})
 try:
  with urlopen(req,timeout=5,context=MONITOR_TLS if url.startswith(MON) else (GATEWAY_TLS if url.startswith(GW) else None)) as r:return r.status,r.read().decode(errors="replace")
 except HTTPError as e:return e.code,e.read().decode(errors="replace")
def get(url):
 with urlopen(Request(url),timeout=5,context=MONITOR_TLS) as r:return json.loads(r.read())

def main():
 actual=hashlib.sha256(canon(BODY)).hexdigest()
 false_digest="f"*64
 code,challenge=post(MON+"/telemetry-challenge",sign_challenge_request(KEY,source="agent",operation_id=BODY["operation_id"]))
 if code!=200:raise SystemExit(f"challenge failed: {code} {challenge}")
 challenge=json.loads(challenge)
 forged=sign_attested_event(KEY,source="agent",operation_id=BODY["operation_id"],
   request_digest=false_digest,sequence_number=SEQUENCE.next(),
   nonce=challenge["nonce"],observed_at=int(time.time()))
 code,result=post(MON+"/agent-intent",{"attestation":forged,"expected_digest":false_digest})
 if code!=200:raise SystemExit(f"monitor did not accept validly signed source statement: {code} {result}")
 code,body=post(GW,BODY)
 if code!=409:raise SystemExit(f"gateway did not fail closed before dispatch: {code} {body}")
 state=get(MON+"/status/"+BODY["operation_id"])
 if state.get("state")!="DISCREPANCY" or state.get("reason")!="EXPECTED_DIGEST_DISAGREEMENT":
  raise SystemExit(f"expected digest disagreement not recorded: {state}")
 if state.get("quarantined") is not True:raise SystemExit(f"operation not quarantined: {state}")
 delivery=state.get("containment_delivery") or {}
 if delivery.get("last_result")!="APPLIED" or not delivery.get("delivered_at"):
  raise SystemExit(f"resource quarantine acknowledgement missing: {delivery}")
 if set(state.get("received_sources",[]))!={"agent","pep"}:
  raise SystemExit(f"unexpected event sources; resource must not have received a write: {state}")
 print(json.dumps({"attack":"COMPROMISED_AGENT_FALSE_DIGEST",
   "gateway_dispatch":"DENIED_BEFORE_RESOURCE_CALL","monitor_reason":state["reason"],
   "resource_containment":"ACKNOWLEDGED","received_sources":state["received_sources"],
   "actual_request_digest":actual,"attacker_reported_digest":false_digest},sort_keys=True))
if __name__=="__main__":main()
