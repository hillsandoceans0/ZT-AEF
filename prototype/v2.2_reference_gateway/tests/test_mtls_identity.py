import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "network_isolation"))
from mtls_identity import (
    PeerIdentityError, peer_spiffe_id, require_peer_identity,
    require_peer_identity_one_of,
)

class FakeConnection:
    def __init__(self, cert): self.cert = cert
    def getpeercert(self): return self.cert

class FakeHandler:
    def __init__(self, cert): self.connection = FakeConnection(cert)

class MTLSPeerIdentityTests(unittest.TestCase):
    def test_exact_spiffe_uri_is_extracted(self):
        handler = FakeHandler({"subjectAltName": [
            ("DNS", "gateway"), ("URI", "spiffe://ztaef/gateway")
        ]})
        self.assertEqual(peer_spiffe_id(handler), "spiffe://ztaef/gateway")
        self.assertEqual(require_peer_identity(handler, "gateway"),
                         "spiffe://ztaef/gateway")

    def test_wrong_service_identity_is_denied(self):
        handler = FakeHandler({"subjectAltName": [
            ("URI", "spiffe://ztaef/agent")
        ]})
        with self.assertRaisesRegex(PeerIdentityError, "NOT_AUTHORIZED"):
            require_peer_identity(handler, "gateway")

    def test_missing_or_ambiguous_identity_is_denied(self):
        with self.assertRaisesRegex(PeerIdentityError, "CERTIFICATE_REQUIRED"):
            peer_spiffe_id(FakeHandler(None))
        with self.assertRaisesRegex(PeerIdentityError, "EXACTLY_ONE"):
            peer_spiffe_id(FakeHandler({"subjectAltName": [
                ("URI", "spiffe://ztaef/agent"),
                ("URI", "spiffe://ztaef/gateway"),
            ]}))

    def test_role_allowlist_and_optional_lab_mode(self):
        handler = FakeHandler({"subjectAltName": [
            ("URI", "spiffe://ztaef/resource")
        ]})
        self.assertEqual(require_peer_identity_one_of(handler, {"agent","resource"}),
                         "spiffe://ztaef/resource")
        self.assertIsNone(require_peer_identity(handler, "gateway", required=False))

if __name__ == "__main__":
    unittest.main()
