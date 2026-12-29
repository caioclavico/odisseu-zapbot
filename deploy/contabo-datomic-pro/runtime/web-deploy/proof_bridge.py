"""Root proof stage. Signed durable progress, never grants release authority."""
import base64,fcntl,json,os,pathlib,re,secrets,stat,tempfile,threading,time
from plan_contract import canonical,decode,require,sha,matches,HEX40,HEX64,TICKET,pinned_ed25519_verifier
from preparation_bridge import read_exact,directory
from candidate_builder import exclusive,sync
from production_guard import guard
from proof_operations import snapshot_dump,build_proof,seal_dump,candidate_and_rollback_image,resource_guard,file_sha,MAX_DUMP
PROTOCOL='odisseu-contabo-proofs-v1';PREFIX='/api/contabo/proofs/';MACHINE='odisseu-contabo-release-machine-v1'
PHASES=('image','backup','restore','rollback-image','completed-no-release','failed-preserved')
FIELDS={'protocol','ticket','sourceSha','version','action','prepReceiptSha256','issuedAt','expiresAt'}

def verify_request(raw,now,verify):
 e=decode(raw,4096);require(set(e)=={'payload','signature'} and isinstance(e['payload'],str) and re.fullmatch('[A-Za-z0-9_-]{86}',e['signature']),'proof-envelope');payload=e['payload'].encode('ascii');signature=base64.urlsafe_b64decode(e['signature']+'==');require(verify(PROTOCOL.encode()+b'\n'+payload,signature) is True,'proof-signature')
 p=decode(payload,2048);require(set(p)==FIELDS and p['protocol']==PROTOCOL and p['action']=='generate-proofs-no-release' and matches(TICKET,p['ticket']) and matches(HEX40,p['sourceSha']) and p['version']=='v0.24.4' and matches(HEX64,p['prepReceiptSha256']),'proof-ticket')
 require(type(p['issuedAt']) is int and type(p['expiresAt']) is int and p['issuedAt']<=now<p['expiresAt']<=p['issuedAt']+90,'proof-expiry');return p

def signed(data,key,now):
 nonce=secrets.token_hex(24);raw=canonical(data).decode('ascii');sig=key.sign('\n'.join((MACHINE,'POST '+PREFIX+'progress',str(now),nonce,raw,'')).encode('ascii'));require(type(sig) is bytes and len(sig)==64,'proof-signature');return canonical(dict(protocol=MACHINE,at=now,nonce=nonce,data=raw,signature=base64.urlsafe_b64encode(sig).rstrip(b'=').decode('ascii')))

def public(out,raw):
 directory(out,0,0o755);fd,tmp=tempfile.mkstemp(prefix='.proof-progress-',dir=out)
 try:
  with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fchmod(f.fileno(),0o444);os.fsync(f.fileno())
  os.replace(tmp,out/'proof-progress.json');sync(out)
 finally:
  if os.path.lexists(tmp):os.unlink(tmp)

def prepared(base,q):
 d=base/'preparation';directory(d,0,0o700);claims=[p for p in d.iterdir() if p.name!='lock'];require(len(claims)==1,'prep-claim');p=claims[0];directory(p,0,0o700)
 raw=read_exact(p/'terminal.json',0,0o400,4096);t=decode(raw);require(sha(raw)==q['prepReceiptSha256'] and t['sourceSha']==q['sourceSha'] and t['state']=='completed' and t['releaseAuthority'] is False,'prep-receipt')
 raw=read_exact(p/'candidate-proof.json',0,0o400,16384);require(sha(raw)==t['proofSha256'],'prep-proof');built=decode(raw);require(built['sourceSha']==q['sourceSha'] and built['version']==q['version'] and built['status']=='PUBLIC_SOURCE_NODE_CANDIDATE_BUILT_NO_RELEASE' and built['releaseAuthority'] is False,'candidate-proof')
 d=base/'candidates'/q['sourceSha'];directory(d,0,0o700);require(read_exact(d/'built.json',0,0o400,16384)==raw,'candidate-built');fixture=read_exact(d/'fixture.cjs',0,0o444,128000);require(sha(fixture)==built['fixtureSha256'],'fixture-proof');return built,fixture

def exact_pg(state):
 # Fetch only current root-owned, previously validated topology; no secrets
 # are included in the returned proof or Site progress record.
 from pathlib import Path
 import host_controller as h
 plan=h._read(Path('/opt/odisseu-contabo-production/topology.json'),state['topologySha256']);p=plan['roles']['postgres'];require(matches(HEX64,p['id']) and re.fullmatch('sha256:[a-f0-9]{64}',p['image_id']),'postgres-topology');return p['id'],p['image_id']

def operations(folder,q,built,fixture,emit):
 state=guard();require(all(state[k]==built[k] for k in ('enrollmentSha256','topologySha256','claimSha256','writerImage')) and state['nodeImage']==built['parentImage'],'live-guard')
 # Exact old/new fixture proof; rollback image remains present, no rollback
 # execution or production plan has been admitted yet.
 emit('image');resource_guard(folder);img=candidate_and_rollback_image(folder,state,built,fixture);exclusive(folder/'image.json',canonical(img));require(guard()==state,'image-drift')
 emit('backup');resource_guard(folder);pg,image=exact_pg(state);raw,proof=snapshot_dump(pg,folder);exclusive(folder/'snapshot.json',canonical(proof));require(guard()==state,'backup-drift')
 emit('restore');resource_guard(folder);tag='odisseu-proof-pg:base-'+image[7:23];restore=build_proof(folder,tag,image,proof,b'EXACT_KVS_RESTORE_PARITY_PASS',secret=raw);exclusive(folder/'restore.json',canonical(restore));encrypted=seal_dump(folder,raw,proof);exclusive(folder/'encrypted.json',canonical(encrypted));require(guard()==state,'restore-drift')
 emit('rollback-image');require(img['rollbackExecutionVerified'] is False and img['images']['previous']['image']==state['nodeImage'] and guard()==state,'rollback-image-drift')
 return {'status':'IMAGE_BACKUP_RESTORE_AND_ROLLBACK_IMAGE_PROOFS_NO_RELEASE','sourceSha':q['sourceSha'],'version':q['version'],'candidateImage':built['imageId'],'releaseAuthority':False,'rollbackExecutionVerified':False,'backupReceiptSha256':sha(canonical(encrypted)),'restoreReceiptSha256':sha(canonical(restore)),'imageReceiptSha256':sha(canonical(img))}

# One-time reconciliation for the proved BuildKit 500 KiB refusal. The
# original request, terminal and completed image/backup evidence stay intact.
LIMIT_ERROR=b'ERROR: failed to build: secret backup too big. max size 500KiB\n'

def restore_continuation(stage,recovery,q,built,emit):
 state=guard();require(all(state[k]==built[k] for k in ('enrollmentSha256','topologySha256','claimSha256','writerImage')) and state['nodeImage']==built['parentImage'],'recovery-live-guard')
 imgraw=read_exact(stage/'image.json',0,0o400,16384);img=decode(imgraw);require(img['status']=='CANDIDATE_AND_RETAINED_IMAGE_VERIFIED_NO_RELEASE' and img['releaseAuthority'] is False and img['rollbackExecutionVerified'] is False and img['writerImage']==state['writerImage'] and img['images']['candidate']['image']==built['imageId'] and img['images']['candidate']['fileHashes']==built['files'] and img['images']['previous']['image']==state['nodeImage'],'recovery-image-proof')
 require(read_exact(stage/'restore-build.log',0,0o600,256)==LIMIT_ERROR,'recovery-exact-limit-error')
 require(not any(os.path.lexists(stage/n) for n in ('restore.json','encrypted.json','snapshot.dump.gcm','proofs.json')),'recovery-prior-stage')
 proof=decode(read_exact(stage/'snapshot.json',0,0o400,4096));raw=stage/'snapshot.dump';st=raw.lstat();require(raw.resolve()==raw and stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600 and 500*1024<st.st_size==proof['dumpBytes']<=MAX_DUMP and file_sha(raw)==proof['dumpSha256'],'recovery-exact-dump')
 emit('restore');resource_guard(recovery);pg,image=exact_pg(state);tag='odisseu-proof-pg:base-'+image[7:23];restore=build_proof(recovery,tag,image,proof,b'EXACT_KVS_RESTORE_PARITY_PASS',secret=raw);exclusive(recovery/'restore.json',canonical(restore));encrypted=seal_dump(recovery,raw,proof);exclusive(recovery/'encrypted.json',canonical(encrypted));require(guard()==state,'recovery-restore-drift')
 emit('rollback-image');require(guard()==state,'recovery-rollback-image-drift')
 return {'status':'IMAGE_BACKUP_RESTORE_AND_ROLLBACK_IMAGE_PROOFS_NO_RELEASE','sourceSha':q['sourceSha'],'version':q['version'],'candidateImage':built['imageId'],'releaseAuthority':False,'rollbackExecutionVerified':False,'backupReceiptSha256':sha(canonical(encrypted)),'restoreReceiptSha256':sha(canonical(restore)),'imageReceiptSha256':sha(imgraw),'priorFailureReceiptSha256':sha(canonical(q))}

def recover(base,stage,q,t,out,key,clock):
 prior=sha(canonical(q));require(t=={'phase':'failed-preserved','receiptSha256':prior},'recovery-original-terminal')
 intent=decode(read_exact(stage/'restore-recovery-request.json',0,0o400,4096));require(intent=={'sourceSha':q['sourceSha'],'ticket':q['ticket'],'priorFailureReceiptSha256':prior,'action':'continue-exact-buildkit-secret-limit-refusal-no-release'},'recovery-request')
 recovery=stage/'restore-recovery-v2';phase=['restore'];done=threading.Event();lock=threading.Lock()
 def data(p,receipt):return {'kind':'root-proof-recovery-progress','ticket':q['ticket'],'sourceSha':q['sourceSha'],'phase':p,'receiptSha256':receipt,'priorFailureReceiptSha256':prior}
 def publish(p,receipt):public(out,signed(data(p,receipt),key,clock()))
 def pulse():
  with lock:publish(phase[0],None)
 def emit(p):
  require(p in ('restore','rollback-image') and PHASES.index(p)>=PHASES.index(phase[0]),'recovery-phase');phase[0]=p;pulse()
 def loop():
  while not done.wait(10):
   try:pulse()
   except Exception:pass
 if os.path.lexists(recovery):
  directory(recovery,0,0o700);term=recovery/'terminal.json'
  if not term.exists():exclusive(term,canonical({'phase':'failed-preserved','receiptSha256':sha(canonical(intent))}));sync(recovery)
  r=decode(read_exact(term,0,0o400,4096));require(r['phase'] in ('completed-no-release','failed-preserved') and matches(HEX64,r['receiptSha256']),'recovery-terminal')
  if r['phase']=='completed-no-release':require(sha(read_exact(recovery/'proofs.json',0,0o400,16384))==r['receiptSha256'],'recovery-proof-pin')
  else:require(r['receiptSha256']==sha(canonical(intent)),'recovery-failure-pin')
  publish(r['phase'],r['receiptSha256']);return r['phase']
 built,_fixture=prepared(base,q);recovery.mkdir(mode=0o700);exclusive(recovery/'intent.json',canonical(intent));sync(recovery);sync(stage)
 pulse();th=threading.Thread(target=loop,daemon=True);th.start()
 try:
  result=restore_continuation(stage,recovery,q,built,emit);require(result['releaseAuthority'] is False and result['rollbackExecutionVerified'] is False and result['priorFailureReceiptSha256']==prior,'recovery-result');receipt=exclusive(recovery/'proofs.json',canonical(result));terminal='completed-no-release'
 except Exception as ex:
  print('PROOF_RECOVERY_STAGE_REFUSED',phase[0],type(ex).__name__,flush=True);receipt=sha(canonical(intent));terminal='failed-preserved'
 finally:done.set();th.join(timeout=3)
 exclusive(recovery/'terminal.json',canonical({'phase':terminal,'receiptSha256':receipt}));sync(recovery);publish(terminal,receipt);return terminal

def cycle(base,inbox,uid,out,verify,key,clock=lambda:int(time.time()),runner=operations):
 directory(base,0,0o700);directory(inbox,uid,0o700);root=base/'proof-jobs';directory(root,0,0o700);require(not os.path.lexists(base/'admitted'),'proof-only')
 fd=os.open(root/'lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
 try:
  st=os.fstat(fd);require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600,'proof-lock');fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
  jobs=[p for p in root.iterdir() if p.name!='lock'];require(len(jobs)<=1,'proof-single-flight')
  if jobs:
   stage=jobs[0];directory(stage,0,0o700);q=decode(read_exact(stage/'request.json',0,0o400,4096));require(q['ticket']==stage.name,'proof-intent')
   term=stage/'terminal.json'
   if not term.exists():exclusive(term,canonical({'phase':'failed-preserved','receiptSha256':sha(canonical(q))}));sync(stage)
   t=decode(read_exact(term,0,0o400,4096));
   if os.path.lexists(stage/'restore-recovery-request.json'):return recover(base,stage,q,t,out,key,clock)
   data={'kind':'root-proof-progress','ticket':q['ticket'],'sourceSha':q['sourceSha'],'phase':t['phase'],'receiptSha256':t['receiptSha256']};public(out,signed(data,key,clock()));return t['phase']
  try:raw=read_exact(inbox/'proof-ticket.json',uid,0o600,4096)
  except FileNotFoundError:public(out,signed({'kind':'root-proof-heartbeat'},key,clock()));return 'PROOFS_IDLE_NO_RELEASE'
  q=verify_request(raw,clock(),verify);built,fixture=prepared(base,q);stage=root/q['ticket'];stage.mkdir(mode=0o700);exclusive(stage/'request.json',canonical(q));sync(stage);sync(root)
  phase=['image'];done=threading.Event();lock=threading.Lock()
  def pulse():
   with lock:public(out,signed({'kind':'root-proof-progress','ticket':q['ticket'],'sourceSha':q['sourceSha'],'phase':phase[0],'receiptSha256':None},key,clock()))
  def emitter(p):
   require(p in PHASES[:4] and PHASES.index(p)>=PHASES.index(phase[0]),'proof-phase-order');phase[0]=p;pulse()
  def loop():
   while not done.wait(10):
    try:pulse()
    except Exception:pass
  pulse();th=threading.Thread(target=loop,daemon=True);th.start()
  try:
   result=runner(stage,q,built,fixture,emitter);require(result['releaseAuthority'] is False and result['rollbackExecutionVerified'] is False and result['sourceSha']==q['sourceSha'],'proof-result');receipt=exclusive(stage/'proofs.json',canonical(result));terminal='completed-no-release'
  except Exception as ex:
   # Never emit raw SQL/credentials/data. Durable phase identifies exact step.
   print('PROOF_STAGE_REFUSED',phase[0],type(ex).__name__,flush=True);receipt=sha(canonical(q));terminal='failed-preserved'
  finally:done.set();th.join(timeout=3)
  exclusive(stage/'terminal.json',canonical({'phase':terminal,'receiptSha256':receipt}));sync(stage);public(out,signed({'kind':'root-proof-progress','ticket':q['ticket'],'sourceSha':q['sourceSha'],'phase':terminal,'receiptSha256':receipt},key,clock()));return terminal
 finally:os.close(fd)
