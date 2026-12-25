"""Admin-network-only store for independently submitted approval decisions."""
import json, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote
import hashlib

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),
                      ensure_ascii=False,allow_nan=False).encode("utf-8")

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

_decisions={}
_lock=threading.Lock()

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path!="/submit":
            self.send_error(404); return
        try:
            size=int(self.headers.get("Content-Length","0"))
            body=json.loads(self.rfile.read(size) or b"{}")
            request=body["request"]
            approvals=body["approvals"]
            if not isinstance(request,dict) or not isinstance(approvals,list) or not approvals:
                raise ValueError("request and non-empty approvals are required")
            key=digest(request)
            with _lock:
                # One immutable decision bundle per exact request digest.
                if key in _decisions:
                    raise ValueError("DECISION_ALREADY_SUBMITTED")
                _decisions[key]={"request_digest":key,"approvals":approvals}
            payload={"stored":True,"request_digest":key}
            self.send_response(201)
        except (ValueError,KeyError,TypeError) as exc:
            payload={"error":str(exc)}; self.send_response(400)
        self.send_header("Content-Type","application/json")
        data=json.dumps(payload,sort_keys=True).encode()
        self.send_header("Content-Length",str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        prefix="/decision/"
        if not self.path.startswith(prefix):
            self.send_error(404); return
        key=unquote(self.path[len(prefix):])
        with _lock: item=_decisions.get(key)
        if item is None:
            self.send_error(404,"independent approval decisions not found"); return
        data=json.dumps(item,sort_keys=True).encode()
        self.send_response(200); self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(data))); self.end_headers(); self.wfile.write(data)
    def log_message(self,*_): pass

ThreadingHTTPServer(("0.0.0.0",8092),Handler).serve_forever()
