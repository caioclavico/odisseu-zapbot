"""Root-only filesystem bridge. No Site bearer, no outbound Site network.

Root signs only locally verified readiness and terminal journal receipts.
The transport owns the opaque inbox, not any execution code or root journal.
"""
import base64, os,pathlib,re,secrets,stat,tempfile,time,sys
if __name__=="__main__" and sys.flags.isolated:
 sys.path.insert(0,"/opt/odisseu-contabo-release-code")
from plan_contract import canonical,decode,require,sha,matches,HEX64,TICKET
from root_admission import RootAdmission

PROTOCOL='odisseu-contabo-release-machine-v1'
PREFIX='/api/contabo/release/'
MAX=16384
def root_envelope(route,data,key,now,nonce=None):
 require(route in ('readiness','receipt') and data.get('kind')==('root-readiness' if route=='readiness' else 'root-receipt'),'root-envelope-kind')
 nonce=secrets.token_hex(24) if nonce is None else nonce
 require(type(now) is int and matches(TICKET,nonce),'root-envelope-nonce')
 raw=canonical(data).decode('ascii')
 sig=key.sign('\n'.join((PROTOCOL,'POST '+PREFIX+route,str(now),nonce,raw,'')).encode('ascii'))
 require(type(sig) is bytes and len(sig)==64,'root-signature')
 return canonical(dict(protocol=PROTOCOL,at=now,nonce=nonce,data=raw,signature=base64.urlsafe_b64encode(sig).rstrip(b'=').decode('ascii')))
def read_inbox(directory,uid):
 s=directory.lstat();require(directory.resolve()==directory and stat.S_ISDIR(s.st_mode) and s.st_uid==uid and stat.S_IMODE(s.st_mode)==0o700,'transport-directory')
 try:fd=os.open(directory/'ticket.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 except FileNotFoundError:return None
 try:
  s=os.fstat(fd);require(stat.S_ISREG(s.st_mode) and s.st_uid==uid and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=MAX,'transport-ticket-file')
  with os.fdopen(os.dup(fd),'rb') as f:raw=f.read(MAX+1)
  require(len(raw)==s.st_size,'transport-ticket-size');return raw
 finally:os.close(fd)
def write_public(directory,name,raw,owner=0):
 require(name in ('readiness.json','receipt.json','prepare-receipt.json','prepare-progress.json','release-progress.json') and type(raw) is bytes and 0<len(raw)<=MAX,'root-outbox-name')
 s=directory.lstat();require(directory.resolve()==directory and stat.S_ISDIR(s.st_mode) and s.st_uid==owner and stat.S_IMODE(s.st_mode)==0o755,'root-outbox-directory')
 p=directory/name;fd,tmp=tempfile.mkstemp(prefix='.signed-',dir=directory)
 try:
  with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fchmod(f.fileno(),0o444);os.fsync(f.fileno())
  os.replace(tmp,p);d=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
  try:os.fsync(d)
  finally:os.close(d)
 finally:
  if os.path.lexists(tmp):os.unlink(tmp)
def terminal_receipt(root,expected_plan_sha,owner=0):
 """Only a root-owned journal from a claimed ticket may become a receipt."""
 from phase_journal import Journal,PHASES
 j=Journal(root/'journal',owner_uid=owner)
 with j.lock():
  active=j.path/'active.json';paths=[active] if active.exists() else sorted(j.path.glob('*-complete.json'))
  eligible=[]
  for p in paths:
   if p.name=='active.json':s=j._checked(p.name)
   else:
    require(re.fullmatch(r'[a-f0-9]{48}-complete\.json',p.name) is not None,'terminal-name')
    s=j._checked(p.name)
   if s.get('planSha256')!=expected_plan_sha:continue
   require(matches(TICKET,s.get('ticket')) and matches(HEX64,s.get('planSha256')),'terminal-identity')
   claim=j._checked(s['ticket']+'.json')
   require(claim['ticket']==s['ticket'] and claim['planSha256']==s['planSha256'],'terminal-claim')
   if s['state']=='failed-preserved':eligible.append(('failed-preserved',s))
   elif s['phase']=='completed' and s['state']=='complete' and [x['phase'] for x in s['receipts']]==list(PHASES):eligible.append(('completed',s))
  require(len(eligible)<=1,'ambiguous-terminal')
  if not eligible:return None
  state,s=eligible[0];return {'kind':'root-receipt','ticket':s['ticket'],'planSha256':s['planSha256'],'state':state,'receiptSha256':sha(canonical(s))}
def cycle(admission,root_key,inbox,transport_uid,out,clock=lambda:int(time.time())):
 # No root readiness if a ticket already committed. Terminal receipts
 # can be retransmitted with a new nonce without reexecuting any phase.
 cfg=admission.config()
 terminal=terminal_receipt(admission.root,cfg['planSha256'],admission.sealed.owner_uid)
 if terminal:
  write_public(out,'receipt.json',root_envelope('receipt',terminal,root_key,clock()),admission.sealed.owner_uid);return 'TERMINAL_RECEIPT'
 ready=admission.readiness(clock())
 write_public(out,'readiness.json',root_envelope('readiness',ready,root_key,clock()),admission.sealed.owner_uid)
 opaque=read_inbox(inbox,transport_uid)
 if opaque is None:return 'PLAN_READY_NO_TICKET'
 # publish() independently revalidates Site signature, time, live state,
 # proof pins and plan under exclusive journal lock.
 from root_progress import Progress
 progress=Progress('release',root_key,lambda n,b:write_public(out,n,b,admission.sealed.owner_uid),clock).start()
 try:admission.publish(opaque,clock,on_progress=progress)
 finally:progress.close()
 terminal=terminal_receipt(admission.root,cfg['planSha256'],admission.sealed.owner_uid)
 require(terminal is not None,'terminal-receipt-missing')
 write_public(out,'receipt.json',root_envelope('receipt',terminal,root_key,clock()),admission.sealed.owner_uid)
 return 'TERMINAL_RECEIPT'

def main():
 import pwd
 from cryptography.hazmat.primitives.serialization import load_der_private_key
 from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
 require(os.geteuid()==0,'root-required')
 base=pathlib.Path('/opt/odisseu-contabo-sealed-release-v1')
 plan=base/'admitted'
 p=base/'identity'/'root-signing.der';s=p.lstat()
 require(p.resolve()==p and stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,'root-key-metadata')
 key=load_der_private_key(p.read_bytes(),None);require(isinstance(key,Ed25519PrivateKey),'root-key-type')
 uid=pwd.getpwnam('odisseu-release-transport').pw_uid;require(uid>0,'transport-uid')
 inbox=pathlib.Path('/var/lib/odisseu-release-transport');out=pathlib.Path('/run/odisseu-sealed-release-public')
 if not plan.exists():
  # Preparation may build an inert image, never grant release authority.
  from preparation_bridge import cycle as prepare,read_exact
  from plan_contract import pinned_ed25519_verifier
  from production_guard import guard
  c=decode(read_exact(base/'identity'/'site-public.json',0,0o400,4096))
  require(set(c)=={'siteSPKI','siteKeySha256'},'site-public-fields')
  from root_progress import Progress
  progress=Progress('prepare',key,lambda n,b:write_public(out,n,b),lambda:int(time.time())).start()
  try:print(prepare(base,inbox,uid,pinned_ed25519_verifier(c['siteSPKI'],c['siteKeySha256']),key,lambda n,b:write_public(out,n,b),guard,on_progress=progress),flush=True)
  finally:progress.close()
  return
 print(cycle(RootAdmission(plan),key,inbox,uid,out),flush=True)
if __name__=='__main__':
 try:main()
 except Exception as e:
  print('SEALED_ROOT_REFUSED',type(e).__name__,flush=True);raise SystemExit(2)
