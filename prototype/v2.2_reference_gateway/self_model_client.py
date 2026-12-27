"""Agent-side mTLS client and metacognitive integration seam for ZT-AEF.

This adapter connects an agent runtime to the independent self-model service.
It does not execute actions or authorize effects; callers must still submit
every proposed action to the existing independent gateway/PEP.
"""
from __future__ import annotations

import json
import ssl
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from metacognitive_runtime import MetacognitiveEngine


class SelfModelServiceError(RuntimeError):
    pass


class SelfModelClient:
    def __init__(self, base_url: str, *, ca_file: str,
                 client_cert_file: str, client_key_file: str,
                 timeout: float = 5.0):
        if not base_url.startswith("https://"):
            raise ValueError("SELF_MODEL_SERVICE_REQUIRES_HTTPS")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.context = ssl.create_default_context(cafile=ca_file)
        self.context.load_cert_chain(client_cert_file, client_key_file)

    def _request(self, method: str, path: str, body: dict | None = None):
        data = None if body is None else json.dumps(
            body, sort_keys=True, separators=(",", ":")).encode()
        request = Request(self.base_url + path, data=data, method=method,
                          headers={"Content-Type": "application/json",
                                   "Cache-Control": "no-store"})
        try:
            with urlopen(request, timeout=self.timeout, context=self.context) as response:
                return json.loads(response.read())
        except HTTPError as exc:
            raise SelfModelServiceError(
                f"SELF_MODEL_HTTP_{exc.code}") from exc
        except Exception as exc:
            raise SelfModelServiceError("SELF_MODEL_SERVICE_UNAVAILABLE") from exc

    def current(self):
        return self._request("GET", "/self-model/current").get("self_model")

    def history(self):
        return self._request("GET", "/self-model/history").get("history", [])

    def experiences(self):
        return self._request("GET", "/experience").get("experiences", [])

    def save_snapshot(self, snapshot: dict, expected_revision: int):
        return self._request("POST", "/self-model/snapshot",
                             {"snapshot": snapshot, "expected_revision": expected_revision})


class MetacognitiveRuntime:
    """Connect validated experience to evidence-grounded self-model revision."""

    def __init__(self, client: SelfModelClient,
                 engine: MetacognitiveEngine | None = None):
        self.client = client
        self.engine = engine or MetacognitiveEngine()

    def reconcile(self, *, predictions=(), runtime_integrity_envelope=None, now: int):
        current = self.client.current()
        if current is None:
            raise SelfModelServiceError("SELF_MODEL_NOT_INITIALIZED")
        snapshot = current["snapshot"]
        experiences = tuple(self.client.experiences())
        assessment = self.engine.assess(
            snapshot, predictions=tuple(predictions),
            validated_experiences=experiences,
            runtime_integrity_envelope=runtime_integrity_envelope, now=now,
        )
        stored_without_provenance = {key: value for key, value in snapshot.items()
                                     if key != "provenance"}
        if assessment.proposed_snapshot == stored_without_provenance:
            return {"changed": False, "assessment": assessment,
                    "revision": current["revision"]}
        proposed = dict(assessment.proposed_snapshot)
        proposed["observed_at"] = now
        saved = self.client.save_snapshot(proposed, current["revision"])
        return {"changed": True, "assessment": assessment,
                "revision": saved["revision"]}
