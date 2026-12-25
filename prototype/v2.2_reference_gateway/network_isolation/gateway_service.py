"""Minimal PEP proxy with independent resource authorization and monitor event."""
import hashlib, hmac, json, os, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

RESOURCE_URL=os.environ.get("RESOURCE_URL","http://resource:8081/write")
MONITOR_URL=os.environ.get("MONITOR_URL","http://monitor:8090")
PEP_KEY=os.environ.get("PEP_EVIDENCE_KEY","demo-pep-evidence-key-change-me").encode()
APPROVED_BODY=json.dumps({"operation_id":"demo-op-001","action":"write",
 "record":{"message":"authorized via PEP"}},sort_keys=True,separators=(",",":")).encode()
RESOURCE_AUTHORIZATION=json.dumps({"payload":{
 "audience":"demo-resource","expires_at":4102444800,
 "issuer":"ztaef-demo-approval-authority","operation_id":"demo-op-001",
 "policy_version":"demo-policy-v1",
 "request_digest":"63759d58a289a33e495d53e94dd0d50b57f910099a3e7a97329c206c557daf4f"},
 "signature":"390b34ce1728d78a5a77e10fb0143956b92c9148334eba01bd725ad9fa05a025"},
 sort_keys=True,separators=(",",":"))
used=set(); lock=threading.Lock()

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def post_json(url,obj):
    req=Request(url,data=json.dumps(obj,sort_keys=True).encode(),method="POST",
                headers={"Content-Type":"application/json"})
    with urlopen(req,timeout=3) as response: return response.read()

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path!="/execute": self.send_error(404); return
        size=int(self.headers.get("Content-Length","0")); body=self.rfile.read(size) or b"{}"
        if body!=APPROVED_BODY: self.send_error(403,"request is outside the pre-approved fixture"); return
        with lock:
            if "demo-op-001" in used: self.send_error(409,"gateway operation already consumed"); return
            used.add("demo-op-001")
        payload={"source":"pep","event_type":"AUTHORIZATION","operation_id":"demo-op-001",
                 "request_digest":"63759d58a289a33e495d53e94dd0d50b57f910099a3e7a97329c206c557daf4f",
                 "outcome":"ALLOW","observed_at":int(time.time())}
        evidence={**payload,"signature":hmac.new(PEP_KEY,canonical(payload),hashlib.sha256).hexdigest()}
        try:
            post_json(MONITOR_URL+"/pep-authorization",{"evidence":evidence,
                      "expected_digest":payload["request_digest"]})
        except Exception:
            self.send_error(503,"monitor unavailable; execution not dispatched"); return
        request=Request(RESOURCE_URL,data=body,method="POST",headers={
            "Content-Type":"application/json","X-Resource-Authorization":RESOURCE_AUTHORIZATION})
        try:
            with urlopen(request,timeout=4) as response: payload,status=response.read(),response.status
        except HTTPError as exc: status,payload=exc.code,exc.read()
        except Exception: self.send_error(502,"resource outcome requires reconciliation"); return
        self.send_response(status); self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(payload))); self.end_headers(); self.wfile.write(payload)
    def log_message(self,*_): pass

ThreadingHTTPServer(("0.0.0.0",8080),Handler).serve_forever()
