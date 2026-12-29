"""Root-only candidate preparation. No release plan or runtime mutation.

A durable claim is written before building. A crash or refusal remains
preserved, never retries. Only the independent root identity signs receipts.
"""
import base64,fcntl,os,pathlib,secrets,stat,time
from plan_contract import canonical,decode,require,sha,matches,TICKET,HEX40,HEX64,pinned_ed25519_verifier
from candidate_builder import exclusive,sync,build_candidate
from node_patch import verify_preparation,MAX_ZIP

PREFIX='/api/contabo/prepare/'
PROTOCOL='odisseu-contabo-release-machine-v1'

def read_exact(p,uid,mode,limit):
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  s=os.fstat(fd)
  require(stat.S_ISREG(s.st_mode) and s.st_uid==uid and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==mode and 0<s.st_size<=limit,'prep-file')
  with os.fdopen(os.dup(fd),'rb') as f:raw=f.read(limit+1)
  require(len(raw)==s.st_size,'prep-file-size');return raw
 finally:os.close(fd)

def directory(p,uid,mode):
 s=p.lstat();require(p.resolve()==p and stat.S_ISDIR(s.st_mode) and s.st_uid==uid and stat.S_IMODE(s.st_mode)==mode,'prep-directory')

def sign_receipt(data,key,now):
 require(data.get('kind')=='root-prep-receipt' and matches(TICKET,data.get('ticket')) and matches(HEX40,data.get('sourceSha')) and matches(HEX64,data.get('receiptSha256')) and data.get('state') in ('completed','failed-preserved'),'prep-terminal')
 nonce=secrets.token_hex(24);raw=canonical(data).decode('ascii')
 sig=key.sign('\n'.join((PROTOCOL,'POST '+PREFIX+'receipt',str(now),nonce,raw,'')).encode('ascii'))
 require(type(sig) is bytes and len(sig)==64,'prep-root-signature')
 return canonical(dict(protocol=PROTOCOL,at=now,nonce=nonce,data=raw,signature=base64.urlsafe_b64encode(sig).rstrip(b'=').decode('ascii')))

def cycle(base,inbox,transport_uid,verify,key,write_public,guard,clock=lambda:int(time.time()),builder=build_candidate,owner_uid=0,on_progress=None):
 directory(base,owner_uid,0o700);directory(inbox,transport_uid,0o700)
 jobs=base/'preparation';directory(jobs,owner_uid,0o700)
 candidates=base/'candidates';directory(candidates,owner_uid,0o700)
 fd=os.open(jobs/'lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
 try:
  s=os.fstat(fd);require(stat.S_ISREG(s.st_mode) and s.st_uid==owner_uid and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,'prep-lock')
  fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
  # A single unresolved or completed claim is intentionally retained.
  # A future release version requires its own approved profile/admission.
  claims=sorted(p for p in jobs.iterdir() if p.name!='lock')
  require(len(claims)<=1,'prep-many-claims')
  if claims:
   stage=claims[0];require(matches(TICKET,stage.name),'prep-claim-name');directory(stage,owner_uid,0o700)
   intent=decode(read_exact(stage/'intent.json',owner_uid,0o400,4096))
   require(intent['ticket']==stage.name and matches(HEX40,intent['sourceSha']),'prep-intent')
   terminal=stage/'terminal.json'
   if not terminal.exists():
    exclusive(terminal,canonical({'ticket':stage.name,'sourceSha':intent['sourceSha'],'state':'failed-preserved','proofSha256':sha(canonical(intent)),'releaseAuthority':False}));sync(stage)
  else:
   try:raw=read_exact(inbox/'prepare-ticket.json',transport_uid,0o600,4096)
   except FileNotFoundError:return 'PREPARATION_NO_TICKET'
   t=verify_preparation(raw,clock(),verify)
   blob=read_exact(inbox/'prepare-artifact.zip',transport_uid,0o600,MAX_ZIP)
   require(len(blob)==t['artifactSize'] and sha(blob)==t['artifactSha256'],'prep-artifact-pin')
   stage=jobs/t['ticket'];stage.mkdir(mode=0o700)
   intent=dict(ticket=t['ticket'],sourceSha=t['sourceSha'],artifactSha256=t['artifactSha256'],releaseAuthority=False,claimedAt=clock())
   require(intent['claimedAt']<t['expiresAt'],'prep-claim-expired')
   exclusive(stage/'intent.json',canonical(intent));sync(stage);sync(jobs)
   def emit(phase,state,receipt=None):
    if on_progress is not None:
     try:on_progress.prep(intent,phase,state,receipt)
     except Exception:pass
   emit('claimed','complete',sha(canonical(intent)))
   emit('artifact-verified','complete',t['artifactSha256'])
   emit('image-built','in-progress')
   try:
    proof=builder(candidates,t,blob,guard,owner_uid=owner_uid)
    require(proof.get('releaseAuthority') is False and proof.get('status')=='PUBLIC_SOURCE_NODE_CANDIDATE_BUILT_NO_RELEASE' and proof.get('sourceSha')==t['sourceSha'],'prep-built-proof')
    proofsha=exclusive(stage/'candidate-proof.json',canonical(proof));state='completed';emit('image-built','complete',proofsha)
   except Exception:
    proofsha=sha(canonical(intent));state='failed-preserved';emit('image-built','failed-preserved',proofsha)
   terminal=stage/'terminal.json'
   exclusive(terminal,canonical({'ticket':t['ticket'],'sourceSha':t['sourceSha'],'state':state,'proofSha256':proofsha,'releaseAuthority':False}));sync(stage)
   if state=='completed':emit('receipt-pending','complete',sha(terminal.read_bytes()))
  raw=read_exact(terminal,owner_uid,0o400,4096);result=decode(raw)
  require(result['ticket']==stage.name and result['sourceSha']==intent['sourceSha'] and result['releaseAuthority'] is False and result['state'] in ('completed','failed-preserved'),'prep-result')
  if result['state']=='completed':
   require(sha(read_exact(stage/'candidate-proof.json',owner_uid,0o400,16384))==result['proofSha256'],'prep-proof-pin')
  data={'kind':'root-prep-receipt','ticket':stage.name,'sourceSha':result['sourceSha'],'state':result['state'],'receiptSha256':sha(raw)}
  write_public('prepare-receipt.json',sign_receipt(data,key,clock()))
  return 'PREPARATION_'+result['state'].upper().replace('-','_')+'_NO_RELEASE'
 finally:os.close(fd)
