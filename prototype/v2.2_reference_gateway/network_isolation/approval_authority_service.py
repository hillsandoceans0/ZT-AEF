"""Approval issuer validates signed decisions and independent identity records."""
import json, os, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from dynamic_approval import Approval, ApprovalPolicy, decode_key, issue_resource_artifact
from identity_verification import IdentityDenied, verify_identity_record

DECISION_URL=os.environ.get("DECISION_URL","http://approval_decisions:8092")
IDENTITY_URL=os.environ.get("IDENTITY_REGISTRY_URL","http://identity_registry:8093")
REGISTRY_PUBLIC_KEY=decode_key(os.environ["IDENTITY_REGISTRY_PUBLIC_KEY"])
ISSUER_PRIVATE_KEY=decode_key(os.environ["ISSUER_PRIVATE_KEY"])
POLICY_VERSION=os.environ.get("APPROVAL_POLICY_VERSION","policy-dynamic-1")
THRESHOLDS={"LOW":(1,0),"HIGH":(2,1),"CRITICAL":(3,2)}

def fetch_decisions(request):
    from urllib.parse import quote
    from dynamic_approval import digest
    url=DECISION_URL+"/decision/"+quote(digest(request))
    req=Request(url,method="GET")
    with urlopen(req,timeout=3) as response:
        result=json.loads(response.read())
    if result.get("request_digest") != digest(request):
        raise PermissionError("DECISION_REQUEST_DIGEST_MISMATCH")
    return result

def fetch_identity(subject, now):
    from urllib.parse import quote
    req=Request(IDENTITY_URL+"/identity/"+quote(subject),method="GET")
    try:
        with urlopen(req,timeout=3) as response:
            envelope=json.loads(response.read())
    except HTTPError as exc:
        if exc.code == 404:
            raise IdentityDenied("IDENTITY_NOT_ENROLLED") from exc
        raise
    return verify_identity_record(envelope,REGISTRY_PUBLIC_KEY,subject,now=now)

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path!="/authorize":
            self.send_error(404); return
        try:
            size=int(self.headers.get("Content-Length","0"))
            request=json.loads(self.rfile.read(size) or b"{}")
            now=int(time.time())
            if not isinstance(request,dict): raise PermissionError("REQUEST_MUST_BE_OBJECT")
            if request.get("audience")!="demo-resource": raise PermissionError("AUDIENCE_MISMATCH")
            if request.get("policy_version")!=POLICY_VERSION: raise PermissionError("POLICY_VERSION_MISMATCH")
            decision_set=fetch_decisions(request)
            approvals=tuple(Approval(**item) for item in decision_set.get("approvals",[]))
            identities={}
            for subject in sorted({item.approver_id for item in approvals}):
                identities[subject]=fetch_identity(subject,now)
            for approval in approvals:
                if approval.key_id != identities[approval.approver_id]["key_id"]:
                    raise IdentityDenied("APPROVER_KEY_VERSION_MISMATCH")
            approver_keys={subject:item["public_key_bytes"] for subject,item in identities.items()}
            board_ids=frozenset(subject for subject,item in identities.items() if item["role"]=="BOARD")
            policy=ApprovalPolicy(POLICY_VERSION,frozenset(identities),board_ids,THRESHOLDS)
            approved=policy.validate(request,approvals,approver_keys,now=now)
            token=issue_resource_artifact(request,approved,ISSUER_PRIVATE_KEY,now=now,ttl=120)
            body=json.dumps({"authorization":token,"approvers":list(approved),
                "identity_records_verified":len(identities)},sort_keys=True).encode()
            self.send_response(200)
        except HTTPError:
            body=json.dumps({"error":"INDEPENDENT_APPROVALS_NOT_FOUND"}).encode()
            self.send_response(403)
        except (ValueError,TypeError,KeyError,PermissionError) as exc:
            body=json.dumps({"error":str(exc)}).encode()
            self.send_response(403)
        except Exception:
            body=json.dumps({"error":"APPROVAL_OR_IDENTITY_SERVICE_UNAVAILABLE"}).encode()
            self.send_response(503)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def log_message(self,*_): pass

ThreadingHTTPServer(("0.0.0.0",8091),Handler).serve_forever()
