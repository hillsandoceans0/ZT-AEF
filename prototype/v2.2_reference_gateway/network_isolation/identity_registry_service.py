"""Admin-network-only fixture identity registry with signed enrollment records."""
import json, os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote
from dynamic_approval import decode_key, sign_payload

REGISTRY_PRIVATE_KEY=decode_key(os.environ["IDENTITY_REGISTRY_PRIVATE_KEY"])
VALID_FROM=1700000000
VALID_UNTIL=4102444800

def env(name):
    return os.environ[name]

RECORDS={}
for subject, role in (("alice","APPROVER"),("bob","BOARD"),("carol","BOARD")):
    RECORDS[subject]={
        "subject_id":subject,
        "key_id":subject+"-v1",
        "public_key":env("IDENTITY_"+subject.upper()+"_PUBLIC_KEY"),
        "role":role,
        "status":"ACTIVE",
        "valid_from":VALID_FROM,
        "valid_until":VALID_UNTIL,
        "identity_provider":"ztaef-test-identity-registry",
        "assurance":"TEST_FIXTURE_ONLY",
    }

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        prefix="/identity/"
        if not self.path.startswith(prefix):
            self.send_error(404); return
        subject=unquote(self.path[len(prefix):])
        payload=RECORDS.get(subject)
        if payload is None:
            self.send_error(404,"identity not enrolled"); return
        envelope={"payload":payload,"signature":sign_payload(REGISTRY_PRIVATE_KEY,payload)}
        data=json.dumps(envelope,sort_keys=True).encode()
        self.send_response(200); self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(data))); self.end_headers(); self.wfile.write(data)
    def log_message(self,*_): pass

ThreadingHTTPServer(("0.0.0.0",8093),Handler).serve_forever()
