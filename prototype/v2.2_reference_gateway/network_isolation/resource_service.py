"""Protected resource with an independent authorization check and replay guard."""
import hashlib, hmac, json, os, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from resource_authorization import canonical, verify_resource_authorization, AuthorizationError

AUTH_KEY=os.environ["RESOURCE_AUTHORIZATION_KEY"].encode()
RECEIPT_KEY=os.environ["RESOURCE_RECEIPT_KEY"].encode()
used=set(); sequence=0; lock=threading.Lock()

def signed_receipt(payload):
    return {"payload":payload,"signature":hmac.new(RECEIPT_KEY,canonical(payload),hashlib.sha256).hexdigest()}

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path!="/write": self.send_error(404); return
        try:
            size=int(self.headers.get("Content-Length","0"))
            body=json.loads(self.rfile.read(size) or b"{}")
            token=json.loads(self.headers.get("X-Resource-Authorization","null"))
            auth=verify_resource_authorization(token,body,AUTH_KEY)
        except (ValueError,TypeError,AuthorizationError) as exc:
            self.send_error(403,str(exc)); return
        global sequence
        with lock:
            op=auth["operation_id"]
            if op in used: self.send_error(409,"resource-side replay rejected"); return
            used.add(op); sequence+=1
            receipt=signed_receipt({"source":"protected-resource","operation_id":op,
                "request_digest":auth["request_digest"],"outcome":"SUCCEEDED",
                "resource_sequence":sequence,"observed_at":int(time.time())})
        payload=json.dumps({"status":"SUCCEEDED","stored":body,
            "authorization":auth,"resource_receipt":receipt},sort_keys=True).encode()
        self.send_response(200); self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(payload))); self.end_headers(); self.wfile.write(payload)
    def log_message(self,*_): pass

ThreadingHTTPServer(("0.0.0.0",8081),Handler).serve_forever()
