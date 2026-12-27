"""PostgreSQL persistence for structured self-models and signed experience evidence."""
from __future__ import annotations
import base64, hashlib, json, re
from typing import Any, Mapping
import psycopg
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from production_identity import canonical
from distributed_state import _append_audit, _connect, _verify_audit


class SelfModelStoreError(ValueError): pass
class SelfModelConflict(SelfModelStoreError): pass
class ExperienceValidationError(PermissionError): pass


class ExperienceVerifier:
    REQUIRED = {"event_id", "agent_id", "operation_id", "request_digest", "outcome",
                "observed_at", "validator_id", "evidence_digest"}
    OUTCOMES = {"SUCCEEDED", "FAILED", "ABORTED", "REJECTED"}

    def __init__(self, validator_public_keys: Mapping[str, bytes], max_age_seconds: int = 300):
        if not validator_public_keys or type(max_age_seconds) is not int or max_age_seconds < 1:
            raise ValueError("validator keys and positive freshness window are required")
        self.keys = {}
        for validator_id, raw in validator_public_keys.items():
            if not isinstance(validator_id, str) or not validator_id or not isinstance(raw, bytes) or len(raw) != 32:
                raise ValueError("invalid Ed25519 validator key configuration")
            self.keys[validator_id] = Ed25519PublicKey.from_public_bytes(raw)
        self.max_age_seconds = max_age_seconds

    def verify(self, envelope: Mapping[str, Any], *, now: int) -> dict[str, Any]:
        if type(now) is not int or not isinstance(envelope, Mapping) or set(envelope) != self.REQUIRED | {"signature"}:
            raise ExperienceValidationError("EXPERIENCE_ENVELOPE_FIELDS_INVALID")
        payload = {k: envelope[k] for k in self.REQUIRED}
        for field in ("event_id", "agent_id", "operation_id", "validator_id", "evidence_digest"):
            if not isinstance(payload[field], str) or not payload[field]:
                raise ExperienceValidationError("EXPERIENCE_REQUIRED_FIELD_INVALID")
        if not isinstance(payload["request_digest"], str) or not re.fullmatch(r"[0-9a-f]{64}", payload["request_digest"]):
            raise ExperienceValidationError("EXPERIENCE_REQUEST_DIGEST_INVALID")
        if not re.fullmatch(r"[0-9a-f]{64}", payload["evidence_digest"]):
            raise ExperienceValidationError("EXPERIENCE_EVIDENCE_DIGEST_INVALID")
        if not isinstance(payload["outcome"], str) or payload["outcome"] not in self.OUTCOMES:
            raise ExperienceValidationError("EXPERIENCE_OUTCOME_INVALID")
        if type(payload["observed_at"]) is not int or payload["observed_at"] > now or now-payload["observed_at"] > self.max_age_seconds:
            raise ExperienceValidationError("EXPERIENCE_EVIDENCE_STALE_OR_FUTURE")
        key = self.keys.get(payload["validator_id"])
        signature = envelope["signature"]
        if key is None or not isinstance(signature, str):
            raise ExperienceValidationError("EXPERIENCE_VALIDATOR_OR_SIGNATURE_INVALID")
        try:
            key.verify(base64.b64decode(signature, validate=True), canonical(payload))
        except (ValueError, InvalidSignature) as exc:
            raise ExperienceValidationError("EXPERIENCE_SIGNATURE_INVALID") from exc
        return payload


class PostgresSelfModelStore:
    SNAPSHOT_FIELDS = {"identity", "observed_at", "goal_digest", "capability_claims",
        "confidence", "uncertainty", "limitations", "anomalies", "integrity_state", "experience_refs"}
    INTEGRITY_STATES = {"HEALTHY", "DEGRADED", "UNKNOWN", "COMPROMISED"}

    def __init__(self, dsn: str, experience_verifier: ExperienceVerifier):
        self.dsn, self.experience_verifier = dsn, experience_verifier
        with _connect(dsn) as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS ztaef_agent_experience(
                event_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, operation_id TEXT NOT NULL,
                request_digest TEXT NOT NULL, outcome TEXT NOT NULL, observed_at BIGINT NOT NULL,
                validator_id TEXT NOT NULL, evidence_digest TEXT NOT NULL, envelope_json TEXT NOT NULL,
                recorded_at BIGINT NOT NULL,
                UNIQUE(agent_id,operation_id,request_digest,validator_id))""")
            conn.execute("""CREATE INDEX IF NOT EXISTS idx_ztaef_agent_experience
                ON ztaef_agent_experience(agent_id,observed_at,event_id)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS ztaef_self_model_current(
                agent_id TEXT PRIMARY KEY, revision BIGINT NOT NULL, snapshot_json TEXT NOT NULL,
                snapshot_digest TEXT NOT NULL, updated_at BIGINT NOT NULL)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS ztaef_self_model_history(
                agent_id TEXT NOT NULL, revision BIGINT NOT NULL, snapshot_json TEXT NOT NULL,
                snapshot_digest TEXT NOT NULL, previous_digest TEXT NOT NULL, recorded_at BIGINT NOT NULL,
                PRIMARY KEY(agent_id,revision))""")
            conn.execute("""CREATE TABLE IF NOT EXISTS ztaef_self_model_audit(
                sequence BIGINT PRIMARY KEY, observed_at BIGINT NOT NULL, event_json TEXT NOT NULL,
                previous_hash TEXT NOT NULL, event_hash TEXT NOT NULL UNIQUE)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS ztaef_audit_heads(
                stream TEXT PRIMARY KEY, sequence BIGINT NOT NULL, event_hash TEXT NOT NULL)""")

    def record_experience(self, envelope: Mapping[str, Any], *, now: int) -> str:
        p = self.experience_verifier.verify(envelope, now=now)
        with _connect(self.dsn) as conn:
            try:
                conn.execute("""INSERT INTO ztaef_agent_experience
                    (event_id,agent_id,operation_id,request_digest,outcome,observed_at,
                     validator_id,evidence_digest,envelope_json,recorded_at)
                    VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (p["event_id"],p["agent_id"],p["operation_id"],p["request_digest"],
                     p["outcome"],p["observed_at"],p["validator_id"],p["evidence_digest"],
                     canonical(dict(envelope)).decode(),now))
            except psycopg.errors.UniqueViolation as exc:
                raise ExperienceValidationError("EXPERIENCE_ALREADY_RECORDED") from exc
            _append_audit(conn,"self-model","ztaef_self_model_audit",{
                "type":"VALIDATED_EXPERIENCE_RECORDED","event_id":p["event_id"],
                "agent_id":p["agent_id"],"operation_id":p["operation_id"],
                "request_digest":p["request_digest"],"outcome":p["outcome"],
                "validator_id":p["validator_id"],"evidence_digest":p["evidence_digest"]},now)
        return p["event_id"]

    def _normalize(self, agent_id: str, snapshot: Mapping[str, Any], now: int) -> dict[str, Any]:
        if not isinstance(snapshot, Mapping) or set(snapshot) != self.SNAPSHOT_FIELDS:
            raise SelfModelStoreError("SELF_MODEL_FIELDS_INVALID")
        if not isinstance(agent_id,str) or not agent_id or snapshot["identity"] != agent_id:
            raise SelfModelStoreError("SELF_MODEL_AGENT_BINDING_MISMATCH")
        if type(snapshot["observed_at"]) is not int or not 0 <= snapshot["observed_at"] <= now:
            raise SelfModelStoreError("SELF_MODEL_TIMESTAMP_INVALID")
        if not isinstance(snapshot["goal_digest"],str) or not snapshot["goal_digest"]:
            raise SelfModelStoreError("SELF_MODEL_GOAL_DIGEST_INVALID")
        for field in ("capability_claims","limitations","anomalies","experience_refs"):
            value=snapshot[field]
            if not isinstance(value,(list,tuple)) or any(not isinstance(v,str) or not v for v in value):
                raise SelfModelStoreError("SELF_MODEL_"+field.upper()+"_INVALID")
            if len(value)!=len(set(value)):
                raise SelfModelStoreError("SELF_MODEL_"+field.upper()+"_DUPLICATED")
        for field in ("confidence","uncertainty"):
            value=snapshot[field]
            if isinstance(value,bool) or not isinstance(value,(int,float)) or not 0<=value<=1:
                raise SelfModelStoreError("SELF_MODEL_"+field.upper()+"_INVALID")
        if not isinstance(snapshot["integrity_state"],str) or snapshot["integrity_state"] not in self.INTEGRITY_STATES:
            raise SelfModelStoreError("SELF_MODEL_INTEGRITY_STATE_INVALID")
        return {"identity":agent_id,"observed_at":snapshot["observed_at"],
            "goal_digest":snapshot["goal_digest"],"capability_claims":sorted(snapshot["capability_claims"]),
            "confidence":float(snapshot["confidence"]),"uncertainty":float(snapshot["uncertainty"]),
            "limitations":list(snapshot["limitations"]),"anomalies":list(snapshot["anomalies"]),
            "integrity_state":snapshot["integrity_state"],"experience_refs":sorted(snapshot["experience_refs"]),
            "provenance":"AGENT_SELF_REPORT"}

    def record_snapshot(self, agent_id: str, snapshot: Mapping[str, Any], *,
                        expected_revision: int, now: int) -> dict[str, Any]:
        if type(expected_revision) is not int or expected_revision<0 or type(now) is not int or now<0:
            raise SelfModelStoreError("SELF_MODEL_REVISION_OR_TIME_INVALID")
        normalized=self._normalize(agent_id,snapshot,now)
        snapshot_json=canonical(normalized).decode()
        digest=hashlib.sha256(snapshot_json.encode()).hexdigest()
        refs=normalized["experience_refs"]
        with _connect(self.dsn) as conn:
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",(agent_id,))
            current=conn.execute("SELECT revision,snapshot_digest FROM ztaef_self_model_current WHERE agent_id=%s FOR UPDATE",(agent_id,)).fetchone()
            actual=0 if current is None else current["revision"]
            if actual!=expected_revision: raise SelfModelConflict("SELF_MODEL_REVISION_CONFLICT")
            if refs:
                rows=conn.execute("SELECT event_id FROM ztaef_agent_experience WHERE agent_id=%s AND event_id=ANY(%s)",(agent_id,refs)).fetchall()
                if {r["event_id"] for r in rows}!=set(refs):
                    raise SelfModelStoreError("SELF_MODEL_REFERENCES_UNVALIDATED_EXPERIENCE")
            revision=actual+1
            previous="0"*64 if current is None else current["snapshot_digest"]
            conn.execute("""INSERT INTO ztaef_self_model_history
                (agent_id,revision,snapshot_json,snapshot_digest,previous_digest,recorded_at)
                VALUES(%s,%s,%s,%s,%s,%s)""",(agent_id,revision,snapshot_json,digest,previous,now))
            conn.execute("""INSERT INTO ztaef_self_model_current
                (agent_id,revision,snapshot_json,snapshot_digest,updated_at)
                VALUES(%s,%s,%s,%s,%s) ON CONFLICT(agent_id) DO UPDATE SET
                revision=excluded.revision,snapshot_json=excluded.snapshot_json,
                snapshot_digest=excluded.snapshot_digest,updated_at=excluded.updated_at""",
                (agent_id,revision,snapshot_json,digest,now))
            _append_audit(conn,"self-model","ztaef_self_model_audit",{
                "type":"SELF_MODEL_REVISION_RECORDED","agent_id":agent_id,"revision":revision,
                "snapshot_digest":digest,"previous_digest":previous,"experience_refs":refs,
                "provenance":"AGENT_SELF_REPORT"},now)
        return {"agent_id":agent_id,"revision":revision,"snapshot":normalized,
                "snapshot_digest":digest,"previous_digest":previous}

    def get_current(self, agent_id: str):
        with _connect(self.dsn) as conn:
            row=conn.execute("SELECT revision,snapshot_json,snapshot_digest,updated_at FROM ztaef_self_model_current WHERE agent_id=%s",(agent_id,)).fetchone()
        return None if row is None else {"agent_id":agent_id,"revision":row["revision"],
            "snapshot":json.loads(row["snapshot_json"]),"snapshot_digest":row["snapshot_digest"],"updated_at":row["updated_at"]}

    def get_history(self, agent_id: str):
        with _connect(self.dsn) as conn:
            rows=conn.execute("SELECT revision,snapshot_json,snapshot_digest,previous_digest,recorded_at FROM ztaef_self_model_history WHERE agent_id=%s ORDER BY revision",(agent_id,)).fetchall()
        return [{"revision":r["revision"],"snapshot":json.loads(r["snapshot_json"]),
            "snapshot_digest":r["snapshot_digest"],"previous_digest":r["previous_digest"],"recorded_at":r["recorded_at"]} for r in rows]

    def get_experience(self, agent_id: str, limit: int = 100):
        if type(limit) is not int or not 1<=limit<=1000: raise ValueError("experience limit must be between 1 and 1000")
        with _connect(self.dsn) as conn:
            rows=conn.execute("""SELECT event_id,operation_id,request_digest,outcome,observed_at,validator_id,evidence_digest
                FROM ztaef_agent_experience WHERE agent_id=%s ORDER BY observed_at DESC,event_id LIMIT %s""",(agent_id,limit)).fetchall()
        return [dict(r) for r in rows]

    def verify_audit_chain(self):
        with _connect(self.dsn) as conn: return _verify_audit(conn,"ztaef_self_model_audit")
