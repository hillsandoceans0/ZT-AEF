"""Gateway emits a separately signed, challenge-bound PEP authorization event."""
import hashlib,json,os,ssl,threading,time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from telemetry_attestation import load_private_key,sign_attested_event,sign_challenge_request,sequence_for_source
from monitor_dispatch_gate import MonitorDispatchDenied,assert_dispatchable_monitor_state
from mtls_identity import require_peer_identity
RESOURCE=os.environ.get("RESOURCE_URL","http://resource:8081/write");AUTH=os.environ.get("AUTHORITY_URL","http://approval_authority:8091/authorize");MON=os.environ.get("MONITOR_URL","http://monitor:8090")
KEY=load_private_key(os.environ["PEP_TELEMETRY_PRIVATE_KEY"]);SEQUENCE=sequence_for_source("pep",os.environ.get("TELEMETRY_SEQUENCE_DB","/sequence/pep.sqlite3"));USED=set();LOCK=threading.Lock()
AUTH_TLS=None
if AUTH.startswith("https://"):
 AUTH_TLS=ssl.create_default_context(cafile=os.environ["AUTHORITY_TLS_CA_FILE"])
 AUTH_TLS.load_cert_chain(os.environ["AUTHORITY_TLS_CLIENT_CERT_FILE"],os.environ["AUTHORITY_TLS_CLIENT_KEY_FILE"])
RESOURCE_TLS=None
if RESOURCE.startswith("https://"):
 RESOURCE_TLS=ssl.create_default_context(cafile=os.environ["RESOURCE_TLS_CA_FILE"])
 RESOURCE_TLS.load_cert_chain(os.environ["RESOURCE_TLS_CLIENT_CERT_FILE"],os.environ["RESOURCE_TLS_CLIENT_KEY_FILE"])
MONITOR_TLS=None
if MON.startswith("https://"):
 MONITOR_TLS=ssl.create_default_context(cafile=os.environ["MONITOR_TLS_CA_FILE"])
 MONITOR_TLS.load_cert_chain(os.environ["MONITOR_TLS_CLIENT_CERT_FILE"],os.environ["MONITOR_TLS_CLIENT_KEY_FILE"])
def canon(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def post(url,obj,headers=None):
 req=Request(url,data=canon(obj),method="POST",headers={"Content-Type":"application/json",**(headers or {})})
 context=AUTH_TLS if url==AUTH else (RESOURCE_TLS if url.startswith(RESOURCE) else (MONITOR_TLS if url.startswith(MON) else None))
 with urlopen(req,timeout=4,context=context) as r:return r.read()
class Handler(BaseHTTPRequestHandler):
 def do_POST(self):
  if self.path!="/execute":self.send_error(404);return
  try:require_peer_identity(self,"agent",required=os.environ.get("GATEWAY_TLS_REQUIRED","false").lower()=="true")
  except PermissionError as e:self.send_error(403,str(e));return
  try:
   n=int(self.headers.get("Content-Length","0"));body=json.loads(self.rfile.read(n) or b"{}")
   if not isinstance(body,dict) or any(k not in body for k in ("operation_id","audience","policy_version","impact_tier","parameters")):raise ValueError("incomplete operation")
   op=body["operation_id"]
   with LOCK:
    if not isinstance(op,str) or not op:raise ValueError("invalid operation id")
    if op in USED:self.send_error(409,"gateway operation consumed");return
    USED.add(op)
   token=json.loads(post(AUTH,body))["authorization"]
  except HTTPError:self.send_error(403,"approval denied");return
  except (ValueError,TypeError,KeyError) as e:self.send_error(400,str(e));return
  digest=hashlib.sha256(canon(body)).hexdigest()
  try:
   ch=json.loads(post(MON+"/telemetry-challenge",sign_challenge_request(KEY,source="pep",operation_id=op)))
   att=sign_attested_event(KEY,source="pep",operation_id=op,request_digest=digest,sequence_number=SEQUENCE.next(),nonce=ch["nonce"],observed_at=int(time.time()))
   monitor_status=json.loads(post(MON+"/pep-authorization",{"attestation":att,"expected_digest":digest}))
   assert_dispatchable_monitor_state(monitor_status)
  except MonitorDispatchDenied as e:
   self.send_error(409,"monitor integrity gate denied dispatch: "+str(e));return
  except Exception:self.send_error(503,"PEP attestation or monitor integrity check unavailable; not dispatched");return
  try:result=post(RESOURCE,body,{"X-Resource-Authorization":json.dumps(token,separators=(",",":"))});status=200
  except HTTPError as e:status,result=e.code,e.read()
  except Exception:self.send_error(502,"resource outcome unknown");return
  self.send_response(status);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(result)));self.end_headers();self.wfile.write(result)
 def log_message(self,*a):pass
server=ThreadingHTTPServer(("0.0.0.0",8080),Handler)
if os.environ.get("GATEWAY_TLS_REQUIRED","false").lower()=="true":
 tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
 tls.load_cert_chain(os.environ["GATEWAY_TLS_CERT_FILE"],os.environ["GATEWAY_TLS_KEY_FILE"])
 tls.load_verify_locations(cafile=os.environ["GATEWAY_TLS_CA_FILE"])
 tls.verify_mode=ssl.CERT_REQUIRED
 server.socket=tls.wrap_socket(server.socket,server_side=True)
server.serve_forever()
