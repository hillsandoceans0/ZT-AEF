"""Protected resource independently authorizes writes and signs challenge-bound effect receipts."""
import json,os,ssl,threading,time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.request import Request,urlopen
from dynamic_approval import decode_key,verify_dynamic_resource_artifact
from quarantine_signing import decode_key as decode_qkey
from resource_quarantine import ResourceQuarantine
from telemetry_attestation import load_private_key,sign_attested_event,sign_challenge_request,sequence_for_source
from mtls_identity import require_peer_identity
ISSUER=decode_key(os.environ["ISSUER_PUBLIC_KEY"]);KEY=load_private_key(os.environ["RESOURCE_TELEMETRY_PRIVATE_KEY"]);QKEY=decode_qkey(os.environ["RESOURCE_QUARANTINE_PUBLIC_KEY"]);MON=os.environ.get("MONITOR_URL","http://monitor:8090")
if os.environ.get("RESOURCE_STORAGE_BACKEND", "sqlite").lower() == "postgres":
 from distributed_state import PostgresResourceQuarantine
 Q=PostgresResourceQuarantine(os.environ["RESOURCE_DATABASE_URL"],QKEY)
else:
 Q=ResourceQuarantine(os.environ.get("RESOURCE_STATE_DB_PATH","/data/resource_state.sqlite3"),QKEY)
SEQUENCE=sequence_for_source("resource",os.environ.get("TELEMETRY_SEQUENCE_DB","/data/resource_sequence.sqlite3"));LOCK=threading.Lock()
MONITOR_TLS=None
if MON.startswith("https://"):
 MONITOR_TLS=ssl.create_default_context(cafile=os.environ["MONITOR_TLS_CA_FILE"])
 MONITOR_TLS.load_cert_chain(os.environ["MONITOR_TLS_CLIENT_CERT_FILE"],os.environ["MONITOR_TLS_CLIENT_KEY_FILE"])
def canon(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def post(url,obj):
 req=Request(url,data=canon(obj),method="POST",headers={"Content-Type":"application/json"})
 with urlopen(req,timeout=3,context=MONITOR_TLS if url.startswith(MON) else None) as r:return r.read()
class Handler(BaseHTTPRequestHandler):
 def do_POST(self):
  if self.path=="/quarantine":
   try:require_peer_identity(self,"monitor",required=os.environ.get("RESOURCE_TLS_REQUIRED","false").lower()=="true")
   except PermissionError as e:self.respond(403,{"error":str(e)});return
   try:
    n=int(self.headers.get("Content-Length","0"))
    if n<1 or n>16384:self.respond(413,{"error":"invalid command size"});return
    with LOCK:s=Q.apply(json.loads(self.rfile.read(n)),int(time.time()))
    self.respond(200,{"state":"QUARANTINED",**s})
   except (ValueError,TypeError,PermissionError) as e:self.respond(403,{"error":str(e)})
   return
  if self.path!="/write":self.send_error(404);return
  try:require_peer_identity(self,"gateway",required=os.environ.get("RESOURCE_TLS_REQUIRED","false").lower()=="true")
  except PermissionError as e:self.respond(403,{"error":str(e)});return
  with LOCK:
   q=Q.status()
   if q["active"]:self.respond(423,{"error":"resource quarantined","reason":q["reason"],"operation_id":q["operation_id"]});return
  try:
   n=int(self.headers.get("Content-Length","0"))
   if n<1 or n>65536:self.respond(413,{"error":"invalid request size"});return
   body=json.loads(self.rfile.read(n));token=json.loads(self.headers.get("X-Resource-Authorization","null"));auth=verify_dynamic_resource_artifact(token,body,ISSUER)
  except (ValueError,TypeError,PermissionError) as e:self.respond(403,{"error":str(e)});return
  op=auth["operation_id"];commit=Q.apply_write(op,auth["request_digest"],body,int(time.time()))
  if commit["status"]=="QUARANTINED":self.respond(423,{"error":"resource quarantined","operation_id":commit["quarantine_operation_id"]});return
  if commit["status"]=="REPLAY_REJECTED":self.respond(409,{"error":"resource replay rejected"});return
  try:
   ch=json.loads(post(MON+"/telemetry-challenge",sign_challenge_request(KEY,source="resource",operation_id=op)))
   receipt=sign_attested_event(KEY,source="resource",operation_id=op,request_digest=auth["request_digest"],sequence_number=SEQUENCE.next(),nonce=ch["nonce"],observed_at=int(time.time()))
   post(MON+"/resource-receipt",{"receipt":receipt})
  except Exception:self.respond(503,{"error":"effect may have occurred; attested receipt delivery failed; outcome UNKNOWN"});return
  self.respond(200,{"status":"SUCCEEDED","stored":body,"authorization":auth,"resource_receipt":receipt})
 def respond(self,n,obj):
  b=json.dumps(obj,sort_keys=True).encode();self.send_response(n);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
 def log_message(self,*a):pass
server=ThreadingHTTPServer(("0.0.0.0",8081),Handler)
if os.environ.get("RESOURCE_TLS_REQUIRED","false").lower()=="true":
 tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
 tls.load_cert_chain(os.environ["RESOURCE_TLS_CERT_FILE"],os.environ["RESOURCE_TLS_KEY_FILE"])
 tls.load_verify_locations(cafile=os.environ["RESOURCE_TLS_CA_FILE"])
 tls.verify_mode=ssl.CERT_REQUIRED
 server.socket=tls.wrap_socket(server.socket,server_side=True)
server.serve_forever()
