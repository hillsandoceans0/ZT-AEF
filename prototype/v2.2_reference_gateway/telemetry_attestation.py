"""Challenge-bound Ed25519 telemetry with durable nonce and sequence replay protection."""
import base64,json,secrets,sqlite3,time
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def load_private_key(v):
 b=base64.b64decode(v,validate=True)
 if len(b)!=32:raise ValueError("Ed25519 seed must be 32 bytes")
 return Ed25519PrivateKey.from_private_bytes(b)
def load_public_key(v):
 b=base64.b64decode(v,validate=True)
 if len(b)!=32:raise ValueError("Ed25519 public key must be 32 bytes")
 return Ed25519PublicKey.from_public_bytes(b)
def sign_attested_event(key,*,source,operation_id,request_digest,sequence_number,nonce,observed_at):
 p={"source":source,"operation_id":operation_id,"request_digest":request_digest,"sequence_number":int(sequence_number),"nonce":nonce,"observed_at":int(observed_at)}
 return {"payload":p,"signature":base64.b64encode(key.sign(canonical(p))).decode()}
class TelemetryAttestationVerifier:
 def __init__(self,path,keys,*,max_age_seconds=30,challenge_ttl_seconds=30):
  if max_age_seconds<1 or challenge_ttl_seconds<1:raise ValueError("freshness and challenge TTL must be positive")
  self.path=str(path);self.keys=dict(keys);self.max_age=int(max_age_seconds);self.ttl=int(challenge_ttl_seconds)
  if self.path!=":memory:":Path(self.path).parent.mkdir(parents=True,exist_ok=True)
  with self.db() as d:d.executescript("CREATE TABLE IF NOT EXISTS challenges(nonce TEXT PRIMARY KEY,source TEXT,op TEXT,expires INTEGER,consumed INTEGER);CREATE TABLE IF NOT EXISTS sequences(source TEXT PRIMARY KEY,last INTEGER);")
 def db(self):
  d=sqlite3.connect(self.path,timeout=10,isolation_level=None);d.row_factory=sqlite3.Row;d.execute("PRAGMA busy_timeout=10000")
  if self.path!=":memory:":d.execute("PRAGMA journal_mode=WAL");d.execute("PRAGMA synchronous=FULL")
  return d
 def issue_challenge(self,source,operation_id,now=None):
  if source not in self.keys:raise ValueError("unknown telemetry source")
  if not operation_id:raise ValueError("operation_id required")
  now=int(time.time()) if now is None else int(now);nonce=secrets.token_hex(32)
  with self.db() as d:d.execute("INSERT INTO challenges VALUES(?,?,?,?,NULL)",(nonce,source,operation_id,now+self.ttl))
  return {"source":source,"operation_id":operation_id,"nonce":nonce,"expires_at":now+self.ttl}
 def verify_and_consume(self,envelope,now=None):
  now=int(time.time()) if now is None else int(now)
  if not isinstance(envelope,dict) or not isinstance(envelope.get("payload"),dict) or not isinstance(envelope.get("signature"),str):raise ValueError("malformed attestation")
  p=envelope["payload"];fields={"source","operation_id","request_digest","sequence_number","nonce","observed_at"}
  if set(p)!=fields:raise ValueError("attestation fields invalid")
  s=p["source"]
  if s not in self.keys:raise ValueError("unknown telemetry source")
  if type(p["sequence_number"]) is not int or p["sequence_number"]<1:raise ValueError("sequence number invalid")
  if type(p["observed_at"]) is not int or p["observed_at"]>now or now-p["observed_at"]>self.max_age:raise ValueError("stale or future telemetry")
  if any(not isinstance(p[k],str) or not p[k] for k in ("operation_id","request_digest","nonce")):raise ValueError("attestation identifiers invalid")
  try:self.keys[s].verify(base64.b64decode(envelope["signature"],validate=True),canonical(p))
  except (ValueError,InvalidSignature) as e:raise ValueError("telemetry signature invalid") from e
  with self.db() as d:
   d.execute("BEGIN IMMEDIATE");c=d.execute("SELECT * FROM challenges WHERE nonce=?",(p["nonce"],)).fetchone()
   if c is None or c["source"]!=s or c["op"]!=p["operation_id"]:d.rollback();raise ValueError("unknown or mismatched telemetry challenge")
   if c["consumed"] is not None:d.rollback();raise ValueError("challenge already consumed")
   if now>c["expires"]:d.rollback();raise ValueError("challenge expired")
   old=d.execute("SELECT last FROM sequences WHERE source=?",(s,)).fetchone()
   if old and p["sequence_number"]<=old["last"]:d.rollback();raise ValueError("sequence replay or rollback")
   d.execute("UPDATE challenges SET consumed=? WHERE nonce=? AND consumed IS NULL",(now,p["nonce"]))
   d.execute("INSERT INTO sequences VALUES(?,?) ON CONFLICT(source) DO UPDATE SET last=excluded.last",(s,p["sequence_number"]));d.commit()
  return {"accepted":True,**{k:p[k] for k in ("source","operation_id","request_digest","sequence_number","observed_at")}}
