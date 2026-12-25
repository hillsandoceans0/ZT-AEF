"""Protected resource with independent authorization, replay guard and receipt feed."""
import hashlib, hmac, json, os, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen
from resource_authorization import canonical, verify_resource_authorization, AuthorizationError

AUTH_KEY=os.environ["RESOURCE_AUTHORIZATION_KEY"].encode()
RECEIPT_KEY=os.environ["RESOURCE_RECEIPT_KEY"].encode()
MONITOR_URL=os.environ.get("MONITOR_URL","http://monitor:8090")
used=set(); sequence=0; lock=threading.Lock()

def signed_receipt(payload):
    return {"payload":payload,"signature":hmac.new(RECEIPT_KEY,canonical(payload),hashlib.sha256).hexdigest()}
def send_receipt(receipt):
    body=json.dumps({"receipt":receipt},sort_keys=True).encode()
    req=Request(MONITOR_URL+"/resource-receipt",data=body,method="POST",
                headers={"Content-Type":"application/json"})
    with urlopen(req,timeout=3) as response: return response.read()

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
        try:
            send_receipt(receipt)
        except Exception:
            # The effect has happened; never misreport it as a clean success.
            self.send_error(503,"effect may have occurred; receipt delivery failed; outcome UNKNOWN"); return
        payload=json.dumps({"status":"SUCCEEDED","stored":body,
            "authorization":auth,"resource_receipt":receipt},sort_keys=True).encode()
        self.send_response(200); self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(payload))); self.end_headers(); self.wfile.write(payload)
    def log_message(self,*_): pass

ThreadingHTTPServer(("0.0.0.0",8081),Handler).serve_forever()
