"""Contabo web release admission contract; deliberately no execution authority.

Validate a locally enrolled immutable plan and a separately signed Site ticket.
No network, shell, Docker, database or WhatsApp access in this module. The
privileged coordinator will consume only a successfully claimed ticket, repeat
preflight under its host lock, and use a fixed implementation of each phase.
"""
import base64
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Callable

PROTOCOL='odisseu-contabo-release-v1'
PLAN_FIELDS=frozenset(('protocol','sourceSha','version','currentEnrollmentSha256','currentTopologySha256','currentClaimSha256','currentNodeImage','currentWriterImage','candidateNodeImage','candidateWriterImage','candidateProofSha256','checkpointSha256','backupReceiptSha256','rollbackReceiptSha256','createdAt','expiresAt','announcement'))
REQUEST_FIELDS=frozenset(('protocol','ticket','action','sourceSha','version','planSha256','enrollmentSha256','announcement','issuedAt','expiresAt'))
ENVELOPE_FIELDS=frozenset(('payload','signature'))
ANNOUNCE_FIELDS=frozenset(('mode','audience','previewSha256'))
HEX40=re.compile(r'[0-9a-f]{40}'); HEX64=re.compile(r'[0-9a-f]{64}'); IMAGE=re.compile(r'sha256:[0-9a-f]{64}'); TICKET=re.compile(r'[0-9a-f]{48}'); VERSION=re.compile(r'v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}')
class Refused(ValueError):pass

def require(value,reason):
 if not value:raise Refused(reason)

def matches(pattern,value):return type(value) is str and pattern.fullmatch(value) is not None

def fields(value,expected):return type(value) is dict and set(value)==expected

def canonical(value):
 try:return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
 except (ValueError,TypeError):raise Refused('not-canonical') from None

def decode(raw,limit=16384):
 require(type(raw) is bytes and 0<len(raw)<=limit,'bad-size')
 def unique(pairs):
  result={}
  for k,v in pairs:
   require(k not in result,'duplicate-key');result[k]=v
  return result
 try:o=json.loads(raw.decode('ascii'),object_pairs_hook=unique,parse_constant=lambda _: (_ for _ in ()).throw(Refused('invalid-number')))
 except (UnicodeError,ValueError) as ex:
  if isinstance(ex,Refused):raise
  raise Refused('invalid-json') from None
 require(canonical(o)==raw,'not-canonical');return o

def sha(raw):return hashlib.sha256(raw).hexdigest()

def announcement(value):
 # This contract accepts the exact seven-day policy only. Actual with-announcement
 # execution remains disabled until the separate runtime proof exists.
 require(fields(value,ANNOUNCE_FIELDS),'announcement-shape')
 if value['mode']=='none':require(value=={'mode':'none','audience':None,'previewSha256':None},'announcement-none')
 else:require(value['mode']=='active-7d' and value['audience']=='confirmed-active-groups-168h' and matches(HEX64,value['previewSha256']),'announcement-scope')
 return value

@dataclass(frozen=True)
class Live:
 enrollment:str;topology:str;claim:str;node_image:str;writer_image:str
 source_physically_retired:bool;ready:bool;checkpoint_sha:str

@dataclass(frozen=True)
class Admission:
 ticket:str;plan_sha:str;revision:str;version:str;announcement_mode:str;expires_at:int


def validate_plan(raw,now,live):
 p=decode(raw);require(fields(p,PLAN_FIELDS) and p['protocol']==PROTOCOL,'plan-shape')
 require(matches(HEX40,p['sourceSha']) and matches(VERSION,p['version']),'candidate')
 for k in ('currentEnrollmentSha256','currentTopologySha256','currentClaimSha256','candidateProofSha256','checkpointSha256','backupReceiptSha256','rollbackReceiptSha256'):require(matches(HEX64,p[k]),'proof-pin')
 for k in ('currentNodeImage','currentWriterImage','candidateNodeImage','candidateWriterImage'):require(matches(IMAGE,p[k]),'image-pin')
 require(type(p['createdAt']) is int and type(p['expiresAt']) is int and p['createdAt']<=now<p['expiresAt']<=p['createdAt']+900,'plan-expired')
 require(p['candidateWriterImage']==p['currentWriterImage'] and p['candidateNodeImage']!=p['currentNodeImage'],'node-only')
 require(live.source_physically_retired is True and live.ready is True,'production-fence-not-ready')
 require((p['currentEnrollmentSha256'],p['currentTopologySha256'],p['currentClaimSha256'],p['currentNodeImage'],p['currentWriterImage'],p['checkpointSha256'])==(live.enrollment,live.topology,live.claim,live.node_image,live.writer_image,live.checkpoint_sha),'runtime-drift')
 announcement(p['announcement']);return p


def verify_admission(plan_bytes,envelope_bytes,*,now,live,expected_plan_sha,verify_site_signature:Callable[[bytes,bytes],bool],verify_local_proof:Callable[[str,str],bool],master_verified:Callable[[str,str],bool],announce_runtime_verified=False):
 """Verify only; the caller must hold a single host lock and commit intent before mutation.
 `verify_local_proof` must verify root-owned sealed artifacts, not accept arbitrary
 digest strings. `master_verified` must verify exact master SHA/version + CI.
 Signature verifier is tied to a separate pinned Site public key.
 """
 require(matches(HEX64,expected_plan_sha) and sha(plan_bytes)==expected_plan_sha,'plan-sha')
 p=validate_plan(plan_bytes,now,live);require(master_verified(p['sourceSha'],p['version']) is True,'ci-not-verified')
 for k in ('candidateProofSha256','checkpointSha256','backupReceiptSha256','rollbackReceiptSha256'):require(verify_local_proof(k,p[k]) is True,'local-proof-not-verified')
 e=decode(envelope_bytes);require(fields(e,ENVELOPE_FIELDS) and type(e['payload']) is str and type(e['signature']) is str and re.fullmatch(r'[A-Za-z0-9_-]{86}',e['signature']),'signed-envelope')
 try:raw=e['payload'].encode('ascii');sig=base64.urlsafe_b64decode(e['signature']+'==')
 except (UnicodeError,ValueError):raise Refused('signature-shape') from None
 require(len(sig)==64 and verify_site_signature(PROTOCOL.encode()+b'\n'+raw,sig) is True,'site-signature')
 q=decode(raw,4096);require(fields(q,REQUEST_FIELDS) and q['protocol']==PROTOCOL and q['action']=='publish-node-only' and matches(TICKET,q['ticket']),'ticket-shape')
 require(type(q['issuedAt']) is int and type(q['expiresAt']) is int and q['issuedAt']<=now<q['expiresAt']<=q['issuedAt']+90 and q['expiresAt']<=p['expiresAt'] and q['issuedAt']>=p['createdAt'],'ticket-expired')
 require((q['sourceSha'],q['version'],q['planSha256'],q['enrollmentSha256'])==(p['sourceSha'],p['version'],expected_plan_sha,p['currentEnrollmentSha256']),'ticket-plan-mismatch')
 require(announcement(q['announcement'])==p['announcement'],'announcement-mismatch')
 require(q['announcement']['mode']=='none' or announce_runtime_verified is True,'announcement-runtime-not-verified')
 return Admission(q['ticket'],expected_plan_sha,p['sourceSha'],p['version'],q['announcement']['mode'],q['expiresAt'])


def pinned_ed25519_verifier(public_spki_b64, expected_spki_sha256):
 """Build the production trust adapter from root-owned enrollment only."""
 from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
 from cryptography.hazmat.primitives.serialization import load_der_public_key
 from cryptography.exceptions import InvalidSignature
 require(type(public_spki_b64) is str and len(public_spki_b64)<=256 and matches(HEX64,expected_spki_sha256),'site-key-pin')
 try:raw=base64.b64decode(public_spki_b64,validate=True);key=load_der_public_key(raw)
 except (ValueError,TypeError):raise Refused('site-key-format') from None
 require(sha(raw)==expected_spki_sha256 and isinstance(key,Ed25519PublicKey),'site-key-mismatch')
 def verify(message,signature):
  try:key.verify(signature,message);return True
  except (InvalidSignature,ValueError,TypeError):return False
 return verify
