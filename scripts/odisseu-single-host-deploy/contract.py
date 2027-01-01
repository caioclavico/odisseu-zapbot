"""One immutable approval; local durable signed event stream. No network clients."""
import base64, hashlib, json, re, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey, Ed25519PrivateKey

PROTOCOL='odisseu-single-host-deploy-v1'
LAB_PROTOCOL='odisseu-single-host-deploy-lab-v1'
def domain(lab_only=False):
    require(type(lab_only)is bool,'contract-lab-only-type')
    return LAB_PROTOCOL if lab_only else PROTOCOL
PHASES=('preflight','drain','checkpoint-backup','fence-prior','stage-candidate','activate-candidate','verify-ready')
PLAN_FIELDS={'protocol','operationId','hostEnrollmentSha256','priorSourceSha','priorImageDigest','candidateSourceSha','artifactSha256','candidateImageDigest','schemaPolicySha256','createdAt','expiresAt'}
OWNER_FIELDS={'protocol','action','planSha256','operationId','approvedAt','expiresAt'}
EVENT_FIELDS={'protocol','operationId','planSha256','sequence','phase','event','previousEventSha256','evidenceSha256','observedAt'}
RECEIPT_FIELDS={'protocol','operationId','planSha256','outcome','activeSourceSha','activeImageDigest','storageIdentitySha256','checkpointSha256','backupSha256','writerExclusive','whatsappReady','observedAt'}
HEX=re.compile('[a-f0-9]{64}'); SRC=re.compile('[a-f0-9]{40}'); IMG=re.compile('sha256:[a-f0-9]{64}')
def require(v,reason):
    if not v:raise ValueError(reason)
def canonical(v):
    return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def digest(v):return hashlib.sha256(canonical(v)).hexdigest()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def match(v,r):return isinstance(v,str) and r.fullmatch(v) is not None
def ts(v):return type(v)is int and 0<v<2**53
def plan(p,lab_only=False):
    require(type(p)is dict and set(p)==PLAN_FIELDS and p['protocol']==domain(lab_only),'plan-fields')
    for k in ('operationId','hostEnrollmentSha256','artifactSha256','schemaPolicySha256'):require(match(p[k],HEX),'plan-hash')
    for k in ('priorSourceSha','candidateSourceSha'):require(match(p[k],SRC),'plan-source')
    for k in ('priorImageDigest','candidateImageDigest'):require(match(p[k],IMG),'plan-image')
    require(p['priorSourceSha']!=p['candidateSourceSha'] and p['priorImageDigest']!=p['candidateImageDigest'],'plan-distinct-candidate')
    require(ts(p['createdAt']) and ts(p['expiresAt']) and 0<p['expiresAt']-p['createdAt']<=1800,'plan-window')
    return p
def seal(payload,key):
    require(isinstance(key,Ed25519PrivateKey),'signer-type')
    raw=payload['protocol'].encode()+b'\n'+canonical(payload)
    return {'payload':payload,'signature':base64.b64encode(key.sign(raw)).decode()}
def verify(envelope,protocol,key):
    require(type(envelope)is dict and set(envelope)=={'payload','signature'} and isinstance(key,Ed25519PublicKey),'envelope-fields')
    p=envelope['payload'];sig=envelope['signature']
    require(type(p)is dict and p.get('protocol')==protocol and isinstance(sig,str),'envelope-domain')
    b=base64.b64decode(sig,validate=True);require(len(b)==64 and base64.b64encode(b).decode()==sig,'envelope-signature-encoding')
    key.verify(b,protocol.encode()+b'\n'+canonical(p));return p
def approval(e,p,key,claimed_at,lab_only=False):
    p=plan(p,lab_only);o=verify(e,domain(lab_only)+'-owner',key)
    require(set(o)==OWNER_FIELDS and o['action']=='deploy-reviewed-artifact' and o['operationId']==p['operationId'] and o['planSha256']==digest(p),'owner-plan')
    require(ts(o['approvedAt']) and ts(o['expiresAt']) and ts(claimed_at) and p['createdAt']<=o['approvedAt']<=claimed_at<o['expiresAt']<=p['expiresAt'],'owner-window')
    return o
def event(e,p,key,seq,previous,evidence,lab_only=False):
    plan(p,lab_only);q=verify(e,domain(lab_only)+'-event',key)
    require(set(q)==EVENT_FIELDS and q['operationId']==p['operationId'] and q['planSha256']==digest(p) and type(q['sequence'])is int and q['sequence']==seq and q['previousEventSha256']==previous and q['evidenceSha256']==digest(evidence) and ts(q['observedAt']),'event-binding')
    require((q['phase'] in (*PHASES,'rollback') and q['event'] in ('intent','complete','refused')) or (q['phase']=='operation' and q['event'] in ('ready','rolled-back','refused')),'event-state')
    return q
def receipt(r,p,outcome,at,lab_only=False):
    plan(p,lab_only);fields=RECEIPT_FIELDS|({'readinessMode','httpOnlyReady'} if lab_only else set())
    require(type(r)is dict and set(r)==fields and r['protocol']==domain(lab_only)+'-receipt' and r['operationId']==p['operationId'] and r['planSha256']==digest(p) and r['outcome']==outcome and r['observedAt']==at,'receipt-binding')
    if lab_only:require(r['readinessMode']=='http-only' and r['whatsappReady'] is False and r['httpOnlyReady'] is (outcome!='refused'),'lab-receipt-no-real-whatsapp')
    if outcome=='refused':
        require(r['activeSourceSha'] is None and r['activeImageDigest'] is None and r['storageIdentitySha256'] is None and r['checkpointSha256'] is None and r['backupSha256'] is None and r['writerExclusive'] is False and r['whatsappReady'] is False,'refused-no-false-readiness')
    else:
        candidate=outcome=='ready';require(outcome in ('ready','rolled-back') and r['activeSourceSha']==p['candidateSourceSha' if candidate else 'priorSourceSha'] and r['activeImageDigest']==p['candidateImageDigest' if candidate else 'priorImageDigest'] and r['writerExclusive'] is True and r['whatsappReady'] is (not lab_only),'receipt-exact-ready')
        for k in ('storageIdentitySha256','checkpointSha256','backupSha256'):require(match(r[k],HEX),'receipt-proof')
    return r
