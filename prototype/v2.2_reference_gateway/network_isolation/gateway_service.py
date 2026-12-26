"""Gateway emits a separately signed, challenge-bound PEP authorization event."""
import hashlib,json,os,threading,time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from telemetry_attestation import load_private_key,sign_attested_event,sign_challenge_request,DurableSequence
from monitor_dispatch_gate import MonitorDispatchDenied,assert_dispatchable_monitor_state
RESOURCE=os.environ.get("RESOURCE_URL","http://resource:8081/write");AUTH=os.environ.get("AUTHORITY_URL","http://approval_authority:8091/authorize");MON=os.environ.get("MONITOR_URL","http://monitor:8090")
KEY=load_private_key(os.environ["PEP_TELEMETRY_PRIVATE_KEY"]);SEQUENCE=DurableSequence(os.environ.get("TELEMETRY_SEQUENCE_DB","/sequence/pep.sqlite3"),"pep");USED=set();LOCK=threading.Lock()
def canon(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def post(url,obj,headers=None):
 req=Request(url,data=canon(obj),method="POST",headers={"Content-Type":"application/json",**(headers or {})})
 with urlopen(req,timeout=4) as r:return r.read()
class Handler(BaseHTTPRequestHandler):
 def do_POST(self):
  if self.path!="/execute":self.send_error(404);return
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
ThreadingHTTPServer(("0.0.0.0",8080),Handler).serve_forever()
