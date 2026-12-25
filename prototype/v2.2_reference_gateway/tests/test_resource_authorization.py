import unittest, hashlib, hmac, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'network_isolation'))
from resource_authorization import AuthorizationError, canonical, request_digest, verify_resource_authorization
KEY=b"resource-verification-test-key"; NOW=1800000000
BODY={"operation_id":"op-1","action":"write","record":{"value":7}}
def artifact(body=BODY, **overrides):
    p={"issuer":"ztaef-demo-approval-authority","audience":"demo-resource","operation_id":body["operation_id"],"request_digest":request_digest(body),"policy_version":"policy-v1","expires_at":NOW+60}
    p.update(overrides)
    return {"payload":p,"signature":hmac.new(KEY,canonical(p),hashlib.sha256).hexdigest()}
class ResourceAuthorizationTests(unittest.TestCase):
    def verify(self,t,b=BODY): return verify_resource_authorization(t,b,KEY,now=NOW)
    def test_exact_authorized_request(self): self.assertEqual(self.verify(artifact())["policy_version"],"policy-v1")
    def test_mutated_request_rejected(self):
        with self.assertRaisesRegex(AuthorizationError,"digest mismatch"): self.verify(artifact(),{**BODY,"record":{"value":8}})
    def test_forged_signature_rejected(self):
        t=artifact(); t["payload"]["audience"]="other"
        with self.assertRaisesRegex(AuthorizationError,"signature"): self.verify(t)
    def test_wrong_audience_rejected(self):
        with self.assertRaisesRegex(AuthorizationError,"audience"): self.verify(artifact(audience="other"))
    def test_expired_artifact_rejected(self):
        with self.assertRaisesRegex(AuthorizationError,"expired"): self.verify(artifact(expires_at=NOW))
    def test_wrong_operation_id_rejected(self):
        with self.assertRaisesRegex(AuthorizationError,"operation identifier"): self.verify(artifact(operation_id="other"))
    def test_wrong_issuer_rejected(self):
        with self.assertRaisesRegex(AuthorizationError,"issuer"): self.verify(artifact(issuer="untrusted"))
    def test_missing_policy_version_rejected(self):
        with self.assertRaisesRegex(AuthorizationError,"policy version"): self.verify(artifact(policy_version=""))
if __name__=="__main__": unittest.main()
