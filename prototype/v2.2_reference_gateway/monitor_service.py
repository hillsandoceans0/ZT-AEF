"""Live collector: Ed25519 challenge verification, durable correlation, containment."""
import hashlib,json,os,ssl,time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import unquote
from urllib.request import Request,urlopen
from discrepancy_monitor import DiscrepancyMonitor,issue_evidence
from durable_monitor_store import DurableMonitorStore
from quarantine_signing import decode_key,sign_quarantine_command
from monitor_sweeper import TimeoutSweeper
from telemetry_attestation import TelemetryAttestationVerifier,load_public_key
from mtls_identity import require_peer_identity,require_peer_identity_one_of
A=os.environ["AGENT_EVIDENCE_KEY"].encode();P=os.environ["PEP_EVIDENCE_KEY"].encode();R=os.environ["RESOURCE_RECEIPT_KEY"].encode()
PUB={"agent":load_public_key(os.environ["AGENT_TELEMETRY_PUBLIC_KEY"]),"pep":load_public_key(os.environ["PEP_TELEMETRY_PUBLIC_KEY"]),"resource":load_public_key(os.environ["RESOURCE_TELEMETRY_PUBLIC_KEY"])}
QKEY=decode_key(os.environ["MONITOR_QUARANTINE_PRIVATE_KEY"]);QURL=os.environ.get("RESOURCE_QUARANTINE_URL","http://resource:8081/quarantine")
RESOURCE_TLS=None
if QURL.startswith("https://"):
 RESOURCE_TLS=ssl.create_default_context(cafile=os.environ["RESOURCE_TLS_CA_FILE"])
 RESOURCE_TLS.load_cert_chain(os.environ["RESOURCE_TLS_CLIENT_CERT_FILE"],os.environ["RESOURCE_TLS_CLIENT_KEY_FILE"])
DB=os.environ.get("MONITOR_DB_PATH","/data/monitor.sqlite3");MON=DiscrepancyMonitor({"agent":A,"pep":P,"resource":R})
if os.environ.get("MONITOR_STORAGE_BACKEND", "sqlite").lower() == "postgres":
 from distributed_state import PostgresDurableMonitorStore, PostgresTelemetryAttestationVerifier
 STORE=PostgresDurableMonitorStore(os.environ["MONITOR_DATABASE_URL"],MON,int(os.environ.get("MONITOR_MISSING_TIMEOUT_SECONDS","10")))
 VERIFY=PostgresTelemetryAttestationVerifier(os.environ["TELEMETRY_DATABASE_URL"],PUB,max_age_seconds=int(os.environ.get("TELEMETRY_MAX_AGE_SECONDS","30")),challenge_ttl_seconds=int(os.environ.get("TELEMETRY_CHALLENGE_TTL_SECONDS","30")),challenge_request_max_age_seconds=int(os.environ.get("TELEMETRY_CHALLENGE_REQUEST_MAX_AGE_SECONDS","30")),challenge_rate_limit=int(os.environ.get("TELEMETRY_CHALLENGE_RATE_LIMIT","60")),challenge_rate_window_seconds=int(os.environ.get("TELEMETRY_CHALLENGE_RATE_WINDOW_SECONDS","60")))
else:
 STORE=DurableMonitorStore(DB,MON,int(os.environ.get("MONITOR_MISSING_TIMEOUT_SECONDS","10")))
 VERIFY=TelemetryAttestationVerifier(os.environ.get("TELEMETRY_DB_PATH","/data/telemetry.sqlite3"),PUB,max_age_seconds=int(os.environ.get("TELEMETRY_MAX_AGE_SECONDS","30")),challenge_ttl_seconds=int(os.environ.get("TELEMETRY_CHALLENGE_TTL_SECONDS","30")),challenge_request_max_age_seconds=int(os.environ.get("TELEMETRY_CHALLENGE_REQUEST_MAX_AGE_SECONDS","30")),challenge_rate_limit=int(os.environ.get("TELEMETRY_CHALLENGE_RATE_LIMIT","60")),challenge_rate_window_seconds=int(os.environ.get("TELEMETRY_CHALLENGE_RATE_WINDOW_SECONDS","60")))
def normalize(envelope,source,event,outcome):
 x=VERIFY.verify_and_consume(envelope)
 if x["source"]!=source:raise ValueError("attested source does not match endpoint")
 return issue_evidence({"agent":A,"pep":P,"resource":R}[source],source=source,event_type=event,operation_id=x["operation_id"],request_digest=x["request_digest"],outcome=outcome,observed_at=x["observed_at"])
def validate_experience(st, evidence):
 if (not os.environ.get("EXPERIENCE_VALIDATOR_URL") or st.get("state")!="CONSISTENT"
     or set(st.get("received_sources",[]))!={"agent","pep","resource"}):
  return "NOT_READY"
 payload={"agent_id":os.environ["ZT_AEF_AGENT_ID"],"operation_id":evidence.operation_id,
  "request_digest":evidence.request_digest,"outcome":evidence.outcome,"observed_at":evidence.observed_at,
  "monitor_state":"CONSISTENT","sources":["agent","pep","resource"]}
 payload["evidence_digest"]=hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(",",":")).encode()).hexdigest()
 ctx=ssl.create_default_context(cafile=os.environ["EXPERIENCE_VALIDATOR_TLS_CA_FILE"])
 ctx.load_cert_chain(os.environ["EXPERIENCE_VALIDATOR_TLS_CLIENT_CERT_FILE"],os.environ["EXPERIENCE_VALIDATOR_TLS_CLIENT_KEY_FILE"])
 req=Request(os.environ["EXPERIENCE_VALIDATOR_URL"].rstrip("/")+"/experience/validate",
  data=json.dumps(payload,sort_keys=True,separators=(",",":")).encode(),method="POST",
  headers={"Content-Type":"application/json","Cache-Control":"no-store"})
 try:
  with urlopen(req,timeout=3,context=ctx) as response:
   result=json.loads(response.read())
  return "VALIDATED" if result.get("status")=="VALIDATED" else "UNCONFIRMED"
 except Exception:
  return "PENDING_RETRY"
def contain(st):
 if not st.get("quarantined"):return "NOT_REQUIRED"
 p={"operation_id":st["operation_id"],"reason":st.get("reason","MONITOR_DISCREPANCY"),"issued_at":int(time.time())}
 req=Request(QURL,data=json.dumps({"payload":p,"signature":sign_quarantine_command(QKEY,p)},sort_keys=True).encode(),method="POST",headers={"Content-Type":"application/json"})
 try:
  with urlopen(req,timeout=3,context=RESOURCE_TLS) as r:x=json.loads(r.read())
  return "APPLIED" if x.get("state")=="QUARANTINED" and x.get("active") else "DELIVERY_UNCONFIRMED"
 except Exception:return "DELIVERY_FAILED"
def record(st):
 result=contain(st)
 if st.get("quarantined"):STORE.record_containment_attempt(st["operation_id"],result)
 return result
class Handler(BaseHTTPRequestHandler):
 def do_POST(self):
  try:
   n=int(self.headers.get("Content-Length","0"))
   if n<1 or n>65536:self.respond(413,{"error":"invalid body size"});return
   d=json.loads(self.rfile.read(n))
   if self.path=="/telemetry-challenge":
    source=d.get("payload",{}).get("source")
    expected={"agent":"agent","pep":"gateway","resource":"resource"}.get(source)
    if expected is None:raise ValueError("unknown telemetry source")
    require_peer_identity(self,expected,required=os.environ.get("MONITOR_TLS_REQUIRED","false").lower()=="true")
    self.respond(200,VERIFY.issue_authenticated_challenge(d));return
   if self.path=="/agent-intent":
    require_peer_identity(self,"agent",required=os.environ.get("MONITOR_TLS_REQUIRED","false").lower()=="true")
    e=normalize(d["attestation"],"agent","INTENT","PROPOSED");expected=d["expected_digest"]
   elif self.path=="/pep-authorization":
    require_peer_identity(self,"gateway",required=os.environ.get("MONITOR_TLS_REQUIRED","false").lower()=="true")
    e=normalize(d["attestation"],"pep","AUTHORIZATION","ALLOW");expected=d["expected_digest"]
   elif self.path=="/resource-receipt":
    require_peer_identity(self,"resource",required=os.environ.get("MONITOR_TLS_REQUIRED","false").lower()=="true")
    e=normalize(d["receipt"],"resource","EFFECT","SUCCEEDED");expected=e.request_digest
   else:self.send_error(404);return
   if not isinstance(expected,str) or not expected:raise ValueError("expected digest required")
   STORE.ingest(e,expected);STORE.sweep_timeouts();s=STORE.status(e.operation_id);s["containment"]=record(s);s["containment_delivery"]=STORE.containment_status(e.operation_id);s["experience_validation"]=STORE.experience_validation_status(e.operation_id);self.respond(200,s)
  except PermissionError as e:self.respond(403,{"error":str(e)})
  except (ValueError,KeyError,TypeError,json.JSONDecodeError) as e:self.respond(400,{"error":str(e)})
 def do_GET(self):
  if not self.path.startswith("/status/"):self.send_error(404);return
  try:require_peer_identity_one_of(self,{"agent","gateway","resource"},required=os.environ.get("MONITOR_TLS_REQUIRED","false").lower()=="true")
  except PermissionError as e:self.respond(403,{"error":str(e)});return
  op=unquote(self.path[len("/status/"):])
  if not op or "/" in op:self.respond(400,{"error":"invalid operation id"});return
  STORE.sweep_timeouts();s=STORE.status(op);s["containment"]=record(s);s["containment_delivery"]=STORE.containment_status(op)
  s["experience_validation"]=STORE.experience_validation_status(op)
  self.respond(200,s)
 def respond(self,n,x):
  b=json.dumps(x,sort_keys=True).encode();self.send_response(n);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
 def log_message(self,*a):pass
if __name__=="__main__":
 TimeoutSweeper(STORE,contain,interval_seconds=float(os.environ.get("MONITOR_SWEEP_INTERVAL_SECONDS","1")),on_experience=validate_experience).start()
 server=ThreadingHTTPServer(("0.0.0.0",8090),Handler)
 if os.environ.get("MONITOR_TLS_REQUIRED","false").lower()=="true":
  tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
  tls.load_cert_chain(os.environ["MONITOR_TLS_CERT_FILE"],os.environ["MONITOR_TLS_KEY_FILE"])
  tls.load_verify_locations(cafile=os.environ["MONITOR_TLS_CA_FILE"])
  tls.verify_mode=ssl.CERT_REQUIRED
  server.socket=tls.wrap_socket(server.socket,server_side=True)
 server.serve_forever()
