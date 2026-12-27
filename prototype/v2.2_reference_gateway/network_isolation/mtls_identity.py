"""SPIFFE URI-SAN authorization for mutually authenticated service connections.

TLS verifies certificate chains. This module separately authorizes the workload
identity for each route; a certificate issued by the same CA is not sufficient.
"""
class PeerIdentityError(PermissionError):
    pass

def peer_spiffe_id(handler):
    try:
        certificate = handler.connection.getpeercert()
    except Exception as exc:
        raise PeerIdentityError("PEER_CERTIFICATE_UNAVAILABLE") from exc
    if not isinstance(certificate, dict):
        raise PeerIdentityError("PEER_CERTIFICATE_REQUIRED")
    sans = certificate.get("subjectAltName", ())
    identities = [
        value for kind, value in sans
        if kind == "URI" and isinstance(value, str)
        and value.startswith("spiffe://ztaef/")
    ]
    if len(identities) != 1:
        raise PeerIdentityError("EXACTLY_ONE_TRUSTED_SPIFFE_ID_REQUIRED")
    return identities[0]

def require_peer_identity(handler, expected, *, required=True):
    if not required:
        return None
    actual = peer_spiffe_id(handler)
    expected_id = expected if expected.startswith("spiffe://") else "spiffe://ztaef/" + expected
    if actual != expected_id:
        raise PeerIdentityError("WORKLOAD_IDENTITY_NOT_AUTHORIZED")
    return actual

def require_peer_identity_one_of(handler, expected, *, required=True):
    if not required:
        return None
    actual = peer_spiffe_id(handler)
    allowed = {
        value if value.startswith("spiffe://") else "spiffe://ztaef/" + value
        for value in expected
    }
    if actual not in allowed:
        raise PeerIdentityError("WORKLOAD_IDENTITY_NOT_AUTHORIZED")
    return actual
