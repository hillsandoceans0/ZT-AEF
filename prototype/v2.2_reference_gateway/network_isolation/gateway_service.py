"""Policy-enforcing gateway: obtains request-bound authorization, never signs it."""
import hashlib, hmac, json, os, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen
from urllib.error import HTTPError

RESOURCE_URL=os.environ.get("RESOURCE_URL","http://resource:8081/write")
AUTHORITY_URL=os.environ.get("AUTHORITY_URL","http://approval_authority:8091/authorize")
MONITOR_URL=os.environ.get("MONITOR_URL","http://monitor:8090")
PEP_KEY=os.environ.get("PEP_EVIDENCE_KEY","demo-pep-evidence-key-change-me").encode()
used=set(); lock=threading.Lock()

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def post_json(url,obj,headers=None):
    req=Request(url,data=canonical(obj),method="POST",
                headers={"Content-Type":"application/json",**(headers or {})})
    with urlopen(req,timeout=4) as response: return response.read()

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path!="/execute": self.send_error(404); return
        try:
            size=int(self.headers.get("Content-Length","0"))
            body=json.loads(self.rfile.read(size) or b"{}")
            if not isinstance(body,dict): raise ValueError("request must be an object")
            required=("operation_id","audience","policy_version","impact_tier","parameters")
            if any(k not in body for k in required): raise ValueError("incomplete operation request")
            with lock:
                op=body["operation_id"]
                if not isinstance(op,str) or not op: raise ValueError("invalid operation id")
                if op in used: self.send_error(409,"gateway operation already consumed"); return
                used.add(op)
            # Approval authority holds approver fixtures and signing key; gateway does not.
            auth_response=json.loads(post_json(AUTHORITY_URL,body))
            token=auth_response["authorization"]
        except HTTPError as exc:
            self.send_error(403,"approval authority denied request"); return
        except (ValueError,TypeError,KeyError) as exc:
            self.send_error(400,str(exc)); return
        digest=hashlib.sha256(canonical(body)).hexdigest()
        evidence_payload={"source":"pep","event_type":"AUTHORIZATION",
            "operation_id":op,"request_digest":digest,"outcome":"ALLOW",
            "observed_at":int(time.time())}
        evidence={**evidence_payload,"signature":hmac.new(
            PEP_KEY,canonical(evidence_payload),hashlib.sha256).hexdigest()}
        try:
            post_json(MONITOR_URL+"/pep-authorization",
                      {"evidence":evidence,"expected_digest":digest})
        except Exception:
            self.send_error(503,"monitor unavailable; execution not dispatched"); return
        try:
            result=post_json(RESOURCE_URL,body,{"X-Resource-Authorization":json.dumps(token,separators=(",",":"))})
            status=200
        except HTTPError as exc:
            status,result=exc.code,exc.read()
        except Exception:
            self.send_error(502,"resource outcome requires reconciliation"); return
        self.send_response(status); self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(result))); self.end_headers(); self.wfile.write(result)
    def log_message(self,*_): pass

ThreadingHTTPServer(("0.0.0.0",8080),Handler).serve_forever()
