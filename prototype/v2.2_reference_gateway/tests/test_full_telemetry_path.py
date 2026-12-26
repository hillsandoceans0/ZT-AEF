import os,tempfile,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from discrepancy_monitor import DiscrepancyMonitor,digest,issue_evidence
from durable_monitor_store import DurableMonitorStore
from telemetry_attestation import TelemetryAttestationVerifier,sign_attested_event
NOW=1800000000
class FullPathTests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.keys={s:Ed25519PrivateKey.generate() for s in ("agent","pep","resource")}
  self.v=TelemetryAttestationVerifier(os.path.join(self.t.name,"attest.db"),{s:k.public_key() for s,k in self.keys.items()})
  self.internal={"agent":b"int-a","pep":b"int-p","resource":b"int-r"};self.m=DiscrepancyMonitor(self.internal)
  self.store=DurableMonitorStore(os.path.join(self.t.name,"monitor.db"),self.m);self.digest=digest({"resource":"ledger","action":"commit"})
 def tearDown(self):self.t.cleanup()
 def send(self,source,seq,reported_digest=None,expected_digest=None):
  op="complete-op";ch=self.v.issue_challenge(source,op,now=NOW);reported=reported_digest or self.digest
  env=sign_attested_event(self.keys[source],source=source,operation_id=op,request_digest=reported,sequence_number=seq,nonce=ch["nonce"],observed_at=NOW)
  accepted=self.v.verify_and_consume(env,now=NOW);kind,outcome=DiscrepancyMonitor.REQUIRED[source]
  e=issue_evidence(self.internal[source],source=source,event_type=kind,operation_id=op,request_digest=accepted["request_digest"],outcome=outcome,observed_at=NOW)
  return self.store.ingest(e,expected_digest or self.digest,now=NOW)
 def test_three_independent_sources_reconcile(self):
  self.send("agent",1);self.send("pep",1);s=self.send("resource",1)
  self.assertEqual(s["state"],"CONSISTENT");self.assertFalse(s["quarantined"])
 def test_replay_rejected_before_correlation(self):
  ch=self.v.issue_challenge("agent","replay-op",now=NOW);e=sign_attested_event(self.keys["agent"],source="agent",operation_id="replay-op",request_digest=self.digest,sequence_number=1,nonce=ch["nonce"],observed_at=NOW)
  self.v.verify_and_consume(e,now=NOW)
  with self.assertRaisesRegex(ValueError,"already consumed"):self.v.verify_and_consume(e,now=NOW)
 def test_compromised_agent_key_cannot_hide_digest_conflict_from_pep_and_resource(self):
  self.send("agent",1,"f"*64,"f"*64)
  self.send("pep",1,self.digest,self.digest)
  s=self.send("resource",1,self.digest,self.digest)
  self.assertEqual(s["state"],"DISCREPANCY");self.assertEqual(s["reason"],"EXPECTED_DIGEST_DISAGREEMENT");self.assertTrue(s["quarantined"])
  self.assertEqual(set(s["received_sources"]),{"agent","pep","resource"})
 def test_compromised_resource_signer_can_forge_an_unperformed_effect(self):
  # No resource write is executed in this test. A stolen resource private key
  # can nevertheless sign a fresh, correctly bound "effect" receipt.
  self.send("agent",1);self.send("pep",1)
  ch=self.v.issue_challenge("resource","complete-op",now=NOW)
  forged=sign_attested_event(self.keys["resource"],source="resource",operation_id="complete-op",
   request_digest=self.digest,sequence_number=1,nonce=ch["nonce"],observed_at=NOW)
  accepted=self.v.verify_and_consume(forged,now=NOW)
  e=issue_evidence(self.internal["resource"],source="resource",event_type="EFFECT",
   operation_id="complete-op",request_digest=accepted["request_digest"],outcome="SUCCEEDED",observed_at=NOW)
  state=self.store.ingest(e,self.digest,now=NOW)
  self.assertEqual(state["state"],"CONSISTENT")
  self.assertFalse(state["quarantined"])
  # This is intentionally a limitation: signatures cannot prove the sink
  # performed the physical effect if both its process and key are compromised.
if __name__=="__main__":unittest.main()
