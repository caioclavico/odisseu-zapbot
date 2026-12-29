"""Fixed root-local publication phases. No remote paths, shell or retries.
The operator installs reviewed exact stage scripts and root-only proof files.
Every call is bound to the active journal intent, immutable plan and code pins.
"""
import hashlib,os,pathlib,re,stat,subprocess,sys,time
from plan_contract import canonical,decode,require,sha,matches,HEX64,TICKET
from preparation_bridge import read_exact,directory
from candidate_builder import exclusive,sync
from proof_operations import snapshot_dump,seal_dump,file_sha,resource_guard
from production_guard import guard
from phase_journal import PHASES
R=pathlib.Path('/opt/odisseu-contabo-production');D=R/'cutover';B=pathlib.Path('/opt/odisseu-contabo-sealed-release-v1');A=B/'admitted';C=A/'phase-code'
ST=D/'ban-0244-v1';OLD=D/'ban-0243-v1';ARCHIVE=D/'retired-ban-0244-v1'
CODE_NAMES={'pause':'pause-ban-0244.py','reconcile':'reconcile-ban-0244.py','readmit':'readmit-ban-0244.py','start':'start-ban-0244-frozen.py','release':'prove-release-ban-0244.py','repin':'repin-ban-0244-site-exporter.py'}

def read(path,limit=16384,mode=0o400):return read_exact(path,0,mode,limit)
def plan_at(root=A):return decode(read(root/'plan.json'))
def exact_live(p,version=None):
 s=guard();require(s['version']==(version or 'v0.24.3'),'live-version')
 if version is None:require((s['enrollmentSha256'],s['topologySha256'],s['claimSha256'],s['nodeImage'],s['writerImage'])==(p['currentEnrollmentSha256'],p['currentTopologySha256'],p['currentClaimSha256'],p['currentNodeImage'],p['currentWriterImage']),'live-drift')
 else:require(s['nodeImage']==p['candidateNodeImage'] and s['writerImage']==p['currentWriterImage'],'candidate-live-drift')
 return s

def verify_archive(recovery,receipt):
 from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
 enc=recovery/'snapshot.dump.gcm';st=enc.lstat();require(enc.resolve()==enc and stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o400 and st.st_size==receipt['dumpBytes']+len(b'ODISSEU-KVS-GCM-V1\n')+12+16 and file_sha(enc)==receipt['backupSha256'],'sealed-backup')
 key=read(recovery/'backup.key',32);require(len(key)==32,'backup-key-size');h=hashlib.sha256()
 with enc.open('rb') as f:
  magic=b'ODISSEU-KVS-GCM-V1\n';header=f.read(len(magic)+12);require(header.startswith(magic),'backup-header');f.seek(-16,2);tag=f.read(16);f.seek(len(header));left=receipt['dumpBytes'];d=Cipher(algorithms.AES(key),modes.GCM(header[len(magic):],tag)).decryptor();d.authenticate_additional_data(header)
  while left:
   chunk=f.read(min(1048576,left));require(chunk,'backup-eof');left-=len(chunk);h.update(d.update(chunk))
  h.update(d.finalize())
 require(h.hexdigest()==receipt['dumpSha256'],'backup-plaintext-digest')
 return {'encryptedSha256':receipt['backupSha256'],'dumpSha256':receipt['dumpSha256'],'dumpBytes':receipt['dumpBytes']}

def verify_journal(root,phase,ticket,plan_sha):
 require(matches(TICKET,ticket) and matches(HEX64,plan_sha),'phase-arguments');p=decode(read(root/'journal'/'active.json',65536,0o600));require(p['ticket']==ticket and p['planSha256']==plan_sha,'phase-ticket')
 if phase=='fresh_release_guard':require(p['phase']=='frozen_verified' and p['state']=='complete','fresh-guard-order')
 else:require(phase in PHASES and p['phase']==phase and p['state']=='in-progress','phase-order')
 return p

def code_pin(name,pins):
 require(name in pins and matches(HEX64,pins[name]),'phase-code-name');raw=read(C/name,1024*1024);require(sha(raw)==pins[name],'phase-code-pin');return C/name

def run_code(name,args,marker,pins,phase,ticket):
 path=code_pin(CODE_NAMES[name],pins);log=A/'logs'/(ticket+'-'+phase+'.log');fd=os.open(log,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'wb') as f:
  p=subprocess.run(['/usr/bin/python3','-I','-B',str(path),*args],stdout=f,stderr=subprocess.STDOUT,timeout=800);f.flush();os.fsync(f.fileno())
 raw=read(log,2*1024*1024,0o600);require(p.returncode==0 and re.search(marker,raw,re.M),'phase-command-refused');return raw

def current_enrollment():return file_sha(D/'enrollment.json')
def recovery_path():
 d=B/'proof-jobs';jobs=[x for x in d.iterdir() if x.name!='lock'];require(len(jobs)==1,'proof-job');x=jobs[0]/'restore-recovery-v2';directory(x,0,0o700);return x

def phase_action(phase,p,pins,ticket):
 if phase=='preflight':
  state=exact_live(p);require(not ST.exists() and not ARCHIVE.exists(),'prior-deploy');return state
 if phase=='backup_verified':
  exact_live(p);r=decode(read(A/'proofs'/'backupReceiptSha256.json'));require(sha(canonical(r))==p['backupReceiptSha256'],'backup-receipt-pin');return verify_archive(recovery_path(),r)
 if phase=='writer_drained':
  exact_live(p);raw=run_code('pause',['authorize-pause-ban-0244'],rb'^BAN_0244_PROTECTED_PAUSE_PASS_NO_RELEASE$',pins,phase,ticket);return {'drainSha256':file_sha(ARCHIVE/'drain.json'),'executionLogSha256':sha(raw)}
 if phase=='checkpoint_verified':
  raw=run_code('reconcile',[],rb'^LIVE_CUTOVER_READONLY_RECONCILIATION_DONE$',pins,phase,ticket);m=re.search(rb'POST_RELEASE_NATIVE_BASES (\d+) (\d+) IMPORTED 74156 448560',raw);require(m is not None and b'NODE_MARKER_PHASE quiescent' in raw,'native-checkpoint');exclusive(ARCHIVE/'native-reconciliation.txt',raw);sync(ARCHIVE)
  # The last pre-release checkpoint is now frozen. Capture a fresh RO backup
  # after the drain, never restore an older database over committed writes.
  sys.path.insert(0,str(R/'controller'));from proof_bridge import exact_pg
  state=decode(read(A/'proofs'/'checkpointSha256.json'))['live'];pg,_=exact_pg(state);folder=A/'release-backup';folder.mkdir(mode=0o700);resource_guard(folder);dump,proof=snapshot_dump(pg,folder);exclusive(folder/'snapshot.json',canonical(proof));encrypted=seal_dump(folder,dump,proof);exclusive(folder/'encrypted.json',canonical(encrypted));sync(folder);verified=verify_archive(folder,encrypted)
  return {'nativeBases':{'pokemon-db-basis':int(m[1]),'platform-db-basis':int(m[2])},'checkpointLogSha256':sha(raw),'freshFrozenBackup':verified}
 if phase=='candidate_readmitted':
  raw=run_code('readmit',['authorize-ban-0244-readmission'],rb'^BAN_0244_READMITTED_NO_RELEASE ',pins,phase,ticket);return {'enrollmentSha256':current_enrollment(),'readmissionSha256':file_sha(ST/'readmission.json'),'executionLogSha256':sha(raw)}
 if phase=='frozen_verified':
  pin=current_enrollment();raw=run_code('start',[pin],rb'^BAN_0244_FROZEN_RELEASE_GUARD_PASS_NO_RELEASE [0-9]+$',pins,phase,ticket);return {'enrollmentSha256':pin,'executionLogSha256':sha(raw)}
 if phase=='fresh_release_guard':
  pin=current_enrollment();raw=run_code('release',['prove',pin],rb'^FROZEN_WRITER_HEALTHY_NODE_CHILD_ABSENT [a-f0-9]{64}$',pins,phase,ticket);return {'enrollmentSha256':pin,'executionLogSha256':sha(raw)}
 if phase=='release_attempted':
  pin=current_enrollment();raw=run_code('release',['release',pin],rb'^NODE_RELEASE_MARKER_PUBLISHED$',pins,phase,ticket);require((D/'release-attempt.json').is_file() and (R/'node-release'/'release.json').is_file(),'release-marker');return {'enrollmentSha256':pin,'executionLogSha256':sha(raw),'readyObserved':b'ODISSEU_CONTABO_WHATSAPP_READY' in raw}
 if phase=='whatsapp_ready':
  s=exact_live(p,p['version']);return s
 if phase=='telemetry_restored':
  exact_live(p,p['version']);raw=run_code('repin',[current_enrollment()],rb'^SITE_TELEMETRY_TIMER_ACTIVE_60S$',pins,phase,ticket);require(b'SITE_TELEMETRY_REPIN_OUTBOUND_ACCEPTED' in raw,'telemetry-receipt');return {'executionLogSha256':sha(raw),'timerActive':True}
 if phase=='completed':
  s=exact_live(p,p['version']);require(subprocess.check_output(['systemctl','is-active','odisseu-site-telemetry-export.timer'],timeout=10).strip()==b'active','telemetry-inactive');return s
 require(False,'unknown-phase')

def execute(phase,ticket,plan_sha,pin):
 require(os.geteuid()==0 and sys.flags.isolated and sys.dont_write_bytecode,'root-phase');j=verify_journal(A,phase,ticket,plan_sha);raw=read(A/'plan.json');require(sha(raw)==plan_sha,'plan-drift');p=decode(raw);require(p['sourceSha']==j['sourceSha'] and p['version']==j['version']=='v0.24.4','exact-candidate')
 raw=read(C/'manifest.json');require(sha(raw)==pin,'phase-code-manifest-pin');pins=decode(raw);require(set(CODE_NAMES.values())<=set(pins),'phase-code-manifest')
 result=phase_action(phase,p,pins,ticket);artifact=canonical({'ticket':ticket,'planSha256':plan_sha,'phase':phase,'evidence':result});digest=exclusive(A/'proofs'/(ticket+'-'+phase+'.json'),artifact);exclusive(A/'receipts'/(ticket+'-'+phase+'.json'),canonical({'ticket':ticket,'planSha256':plan_sha,'phase':phase,'status':'verified','proofSha256':digest}));sync(A/'proofs');sync(A/'receipts')
