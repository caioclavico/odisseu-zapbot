"""Real disposable Linux adapter used solely for tests, NOT production.

Workers are separate kernel user/mount/net/PID namespaces. Database files are
masked in workers by a private tmpfs and capabilities removed. The broker is
the only SQLite writer and accepts writes solely from one inherited Unix
socketpair (no pathname/credential reuse, no network exposure).
"""
import hashlib,json,os,pathlib,socket,sqlite3,subprocess,time
from contract import *
from orchestrator import poll_health

class Worker:
 def __init__(self,vault,fail=False):
    sentinel=socket.socket();sentinel.bind(('127.0.0.1',0));sentinel.listen();port=sentinel.getsockname()[1]
    a,b=socket.socketpair();self.sock=a;a.settimeout(5);self.f=a.makefile('rwb',buffering=0)
    code=pathlib.Path(__file__).with_name('fixture_worker.py').resolve()
    # The runner checkout may be inside a private home directory. Pass
    # exact public fixture source as a bounded argument to Python -c,
    # without granting filesystem traversal or additional capabilities.
    raw=code.read_bytes();require(0<len(raw)<65536,'fixture-worker-source-size')
    program=raw.decode('utf-8')
    # Each child has its own network and PID namespace, masked volume, and
    # dropped capabilities; only the inherited Unix socket provides access.
    shell='mount -t tmpfs -o size=4096,mode=000 tmpfs "$1" && exec setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs python3 -I -B -c "$2" "$3" "$1" "$4" "$5"'
    self.proc=subprocess.Popen(['unshare','-Urnmfp','--mount-proc','--kill-child','sh','-c',shell,'fixture',str(vault),program,str(b.fileno()),'fail' if fail else 'ok',str(port)],pass_fds=(b.fileno(),),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    b.close()
    try:
      self.hello=json.loads(self.f.readline());require(self.hello['volumeDenied'] is True and self.hello['networkDenied'] is True and self.hello['netns']!=os.readlink('/proc/self/ns/net'),'fixture-kernel-isolation')
    except BaseException:
      self.proc.kill();self.proc.wait();diagnostic=self.proc.stderr.read().decode();self.proc.stderr.close();self.f.close();self.sock.close();raise RuntimeError(diagnostic)
    finally:sentinel.close()
    self.credential=True;self.drained=False
 def request(self,v):
    require(self.credential and self.proc.poll() is None,'fixture-credential-revoked')
    self.f.write(json.dumps(v).encode()+b'\n');return json.loads(self.f.readline())
 def drain(self):r=self.request('drain');self.drained=True;return r
 def stop(self):
    if self.proc.poll() is None:
      self.request('stop');self.proc.wait(timeout=5)
    self.f.close();self.sock.close();self.proc.stderr.close();self.credential=False
 def alive(self):return self.proc.poll() is None
 def probe(self):
    r=self.request('probe');return r.pop('status'),r

class LinuxFixture:
 def __init__(self,root,p,artifact,schema,fail=False,rollback_safe=True):
    self.root=pathlib.Path(root);self.p=p;self.artifact=artifact;self.schema=schema;self.fail=fail;self.rollback_safe=rollback_safe
    self.vault=self.root/'vault';self.vault.mkdir(mode=0o700);self.db=self.vault/'state.db';self.backup=self.vault/'backup.db'
    with sqlite3.connect(self.db) as c:c.execute('CREATE TABLE events(id INTEGER PRIMARY KEY, value TEXT)');c.execute("INSERT INTO events(value) VALUES ('seed')")
    self.storage=digest({'device':self.db.stat().st_dev,'inode':self.db.stat().st_ino})
    self.prior=Worker(self.vault);self.candidate=None;self.active=self.prior;self.retired_prior=None;self.staged=False;self.checkpoint=None;self.done={};self.apply_count={};self.inject=None;self.rolled=False
    self.pending503=0
 def close(self):
    for w in (self.prior,self.candidate,self.retired_prior):
      if w and w.credential:w.stop()
 def exclusive(self):
    workers=[w for w in (self.prior,self.candidate,self.retired_prior) if w and w.credential and w.alive()]
    return len({id(w) for w in workers})==1 and workers[0] is self.active
 def write(self,w):
    require(w is self.active and self.exclusive() and not w.drained and w.request('write')['writeRequest'] is True,'fixture-write-denied')
    with sqlite3.connect(self.db) as c:c.execute("INSERT INTO events(value) VALUES ('writer')")
 def backup_proof(self):
    with sqlite3.connect(self.db) as a:
      a.execute('PRAGMA wal_checkpoint(FULL)')
      with sqlite3.connect(self.backup) as b:a.backup(b)
      rows=a.execute('SELECT * FROM events ORDER BY id').fetchall()
    with sqlite3.connect(f'file:{self.backup}?mode=ro',uri=True) as b:
      require(b.execute('PRAGMA integrity_check').fetchone()==('ok',) and b.execute('SELECT * FROM events ORDER BY id').fetchall()==rows,'fixture-restore-proof')
    # Actually restore to independent disposable database and compare.
    restored=self.vault/'restored.db'
    with sqlite3.connect(f'file:{self.backup}?mode=ro',uri=True) as b, sqlite3.connect(restored) as r:b.backup(r);require(r.execute('SELECT * FROM events ORDER BY id').fetchall()==rows,'fixture-restore-readback')
    return {'checkpointSha256':digest(rows),'backupSha256':sha(self.backup.read_bytes()),'verifiedRestore':True,'storageIdentitySha256':self.storage,'schemaRollbackSafe':self.rollback_safe}
 def ready(self,w):
    def probe():
      code,r=w.probe()
      if code==503:self.pending503+=1
      return code,r
    h=poll_health(probe,time.monotonic()+4)
    with sqlite3.connect(f'file:{self.db}?mode=ro',uri=True) as c:db=c.execute('PRAGMA quick_check').fetchone()==('ok',)
    return {'writerExclusive':self.exclusive(),'whatsappReady':h['whatsappReady'],'nodeReady':h['nodeReady'],'databaseReady':db,'storageIdentitySha256':self.storage}
 def ready_evidence(self,prior):
    out=self.ready(self.prior if prior else self.candidate)
    return {**out,'activeSourceSha':self.p['priorSourceSha' if prior else 'candidateSourceSha'],'activeImageDigest':self.p['priorImageDigest' if prior else 'candidateImageDigest']}
 def actual_storage(self):return digest({'device':self.db.stat().st_dev,'inode':self.db.stat().st_ino})
 def revalidate(self,p,history):require(p==self.p and self.actual_storage()==self.storage,'fixture-storage-identity')
 def observe(self,phase,p,history):
    if phase not in self.done:return 'absent',None
    if phase in ('verify-ready','rollback'):
      w=self.prior if phase=='rollback' else self.candidate
      if not w or not w.alive() or not self.exclusive():return 'unknown',None
      return 'complete',{**self.done[phase],**self.ready_evidence(phase=='rollback')}
    if phase=='fence-prior' and self.prior.credential:return 'unknown',None
    if phase=='checkpoint-backup' and sha(self.backup.read_bytes())!=self.done[phase]['backupSha256']:return 'unknown',None
    return 'complete',self.done[phase]
 def apply(self,phase,p,history):
    self.apply_count[phase]=self.apply_count.get(phase,0)+1
    if phase=='preflight':
      require(sha(self.artifact)==p['artifactSha256'] and sha(self.schema)==p['schemaPolicySha256'] and self.rollback_safe,'fixture-artifact-schema')
      self.ready(self.prior);e={'artifactVerified':True,'sourceRetired':True,'storageIdentitySha256':self.storage,'schemaPolicyVerified':True,'priorReady':True,'runtimeIdentitySha256':digest({'fixture':self.prior.hello,'prior':p['priorSourceSha']}),'provenanceSha256':digest({'fixtureArtifact':p['artifactSha256']}),'buildReceiptSha256':digest({'fixtureImage':p['candidateImageDigest']}),'offlineProofSha256':digest({'fixtureOnly':True}),'artifactSha256':p['artifactSha256'],'schemaPolicySha256':p['schemaPolicySha256'],'hostEnrollmentSha256':p['hostEnrollmentSha256'],'candidateImageDigest':p['candidateImageDigest']}
    elif phase=='drain':e=self.prior.drain()
    elif phase=='checkpoint-backup':e=self.backup_proof()
    elif phase=='fence-prior':
      self.prior.stop();self.active=None;require(not self.prior.alive() and not self.prior.credential,'fixture-prior-fence')
      e={'priorStopped':True,'priorNetworkDetached':True,'priorCredentialRevoked':True,'priorVolumeUnavailable':self.prior.hello['volumeDenied'],'noActiveWriter':True}
    elif phase=='stage-candidate':
      require(not self.prior.alive() and not self.prior.credential and self.candidate is None,'fixture-stage-before-fence');self.staged=True
      e={'candidateSourceSha':p['candidateSourceSha'],'candidateImageDigest':p['candidateImageDigest'],'candidateStopped':True,'candidateNetworkDenied':True,'candidateCredentialAbsent':True,'candidateVolumeUnavailable':True}
    elif phase=='activate-candidate':
      require(self.staged and self.active is None and not self.prior.credential and not self.prior.alive(),'fixture-activation-exclusion')
      self.candidate=Worker(self.vault,self.fail);self.active=self.candidate;require(self.exclusive(),'fixture-candidate-exclusive')
      e={'candidateSourceSha':p['candidateSourceSha'],'candidateImageDigest':p['candidateImageDigest'],'priorStopped':True,'priorNetworkDetached':True,'priorCredentialRevoked':True,'priorVolumeUnavailable':self.prior.hello['volumeDenied'],'candidateExclusiveCredential':True,'candidateNetworkExact':self.candidate.hello['netns']!=os.readlink('/proc/self/ns/net'),'storageIdentitySha256':self.storage}
    elif phase=='verify-ready':e=self.ready_evidence(False)
    elif phase=='rollback':
      require(self.rollback_possible(p,history),'fixture-rollback-unsafe')
      if self.candidate and self.candidate.credential:self.candidate.stop()
      require(self.candidate is None or not self.candidate.alive(),'fixture-candidate-stopped')
      self.retired_prior=self.prior
      if self.prior.credential:self.prior.stop()
      self.prior=Worker(self.vault);self.active=self.prior
      e={**self.ready_evidence(True),'candidateStopped':True,'candidateNetworkDetached':True,'candidateCredentialRevoked':True,'candidateVolumeUnavailable':True,'schemaRollbackSafe':True}
    else:raise ValueError('fixture-phase')
    self.done[phase]=e
    if self.inject==phase:raise SystemExit('simulated-crash-after-real-effect')
 def rollback_possible(self,p,history):
    return self.rollback_safe and 'checkpoint-backup' in history and self.actual_storage()==self.storage
 def preserve_safe_state(self,p,history):
    if self.candidate and self.candidate.credential:self.candidate.stop()
    if self.active is self.candidate:self.active=None
