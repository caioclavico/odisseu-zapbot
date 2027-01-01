"""Concrete Coordinator adapter for hosted disposable Pro SQL lab only.

Not a production adapter. Separate lab signature domain, no real WhatsApp,
no production credentials/host/namespace. A systemd restarted executor derives
physical state from the same signed claim and exact labeled local containers.
"""
import base64, hashlib, json, os, pathlib, re, secrets, signal, subprocess, sys, tempfile, time
from cryptography.hazmat.primitives import serialization
from contract import *
from journal import Journal, private_dir, put, read, sync
from orchestrator import Coordinator
from actual_app_smoke import SOURCES,git
from datomic_pro_application_lab import ProLab,PG,D,LABEL,HERE,call,inspect

BRANCH='refs/heads/test/odisseu-pro-coordinator-lab-v1'
TOTAL=360
RESERVE=90
CASES=('success','startup-exit','never-ready','executor-kill')

def scope():
    require(os.geteuid()==0 and os.getenv('CI')=='true' and os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('RUNNER_ENVIRONMENT')=='github-hosted' and os.getenv('GITHUB_REF')==BRANCH and os.getenv('ODISSEU_PRO_COORDINATOR_LAB_ONLY')=='1','pro-coordinator-lab-only')
def private_write(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as out:out.write(raw);out.flush();os.fsync(out.fileno())
    sync(path.parent)
def key_raw(k):return k.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption())
def pub_spki(k):return base64.b64encode(k.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
def load_key(p):
    st=p.lstat();require(st.st_uid==0 and st.st_nlink==1 and st.st_mode&0o777==0o600 and st.st_size==32 and p.is_file() and not p.is_symlink(),'lab-private-key')
    return Ed25519PrivateKey.from_private_bytes(p.read_bytes())
def boot_id():return pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
def digest_file(p):return hashlib.file_digest(p.open('rb'),'sha256').hexdigest()

def cleanup_case(l):
    # All resources created in a fresh case carry an unpredictable exact label;
    # image build labels are separate. Never enumerate/remove other projects.
    for kind,args in [('container',('ps','-aq')),('network',('network','ls','-q')),('volume',('volume','ls','-q'))]:
        for ident in call(*args,'--filter','label='+l.label).stdout.decode().split():
            l.owned(kind,ident)
            call('rm','-f',ident,check=False) if kind=='container' else call(kind,'rm',ident,check=False)

def native_identity(l):
    r=l.run_pro('coord-native-id-'+secrets.token_hex(6)+'-'+l.id,l.storage,'/app/fixture.sh','native-identity',secrets=('datomic_password','pg_ca'))
    m=re.findall(rb'^PRO_LAB_NATIVE_IDENTITY_PASS ([a-f0-9]{64})$',r.stdout,re.M)
    require(len(m)==1,'coord-native-identity');return m[0].decode()

def backup_fileset(l):
    r=call('run','--rm','--pull','never','--label',l.label,'--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--mount','type=volume,source='+l.clones['cutover']+',target=/backup,readonly','--entrypoint','bash',l.images['jvm'],'-c','set -euo pipefail; cd /backup; test -z "$(find . -type l -print -quit)"; find . -type f -print0 | sort -z | xargs -0 -r sha256sum | sha256sum',timeout=120)
    m=re.fullmatch(rb'([a-f0-9]{64})  -\n',r.stdout);require(m,'coord-backup-fileset');return m[1].decode()

def backup_restore(l,expected):
    fileset=backup_fileset(l)
    # Independent physical SQL volume and independent network/transactor.
    # No original database/peer endpoint or native backup write mount exists
    # inside this restore environment.
    net='coord-restore-net-'+l.id;v='coord-restore-pg-'+l.id;pg='coord-restore-postgres-'+l.id;tx='coord-restore-transactor-'+l.id
    call('network','create','--internal','--label',l.label,net);call('volume','create','--label',l.label,v)
    l.isolated_net(net);l.owned('volume',v)
    call('run','-d','--pull','never','--name',pg,'--label',l.label,'--network',net,'--network-alias','postgres','--security-opt','no-new-privileges','--shm-size','256m','-e','POSTGRES_USER=postgres','-e','POSTGRES_DB=odisseu_staging','-e','POSTGRES_PASSWORD_FILE=/run/secrets/pg_admin','-e','POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256','--mount','type=volume,source='+v+',target=/var/lib/postgresql/data,volume-nocopy','--mount','type=bind,source='+str(l.pro/'postgres/01-init.sh')+',target=/docker-entrypoint-initdb.d/01-init.sh,readonly',*l.mounts('pg_admin','datomic_password','pg_cert','pg_key'),PG)
    try:
        limit=time.monotonic()+60
        while time.monotonic()<limit:
            q=call('exec','-u','postgres',pg,'psql','-XAt','-U','postgres','-d','odisseu_staging','-c',"SELECT count(*) FROM public.datomic_kvs",check=False)
            if q.returncode==0 and q.stdout.strip()==b'0' and call('exec',pg,'pg_isready','-h','127.0.0.1','-U','postgres','-d','odisseu_staging',check=False).returncode==0:break
            time.sleep(1)
        else:raise ValueError('coord-clone-postgres-readiness')
        l.run_pro(tx,net,'/opt/staging/start.sh','transactor',secrets=('datomic_password','pg_ca'),detach=True,aliases=('transactor',))
        limit=time.monotonic()+80
        while time.monotonic()<limit:
            if call('exec',tx,'bash','-c','</dev/tcp/transactor/4334',check=False,timeout=5).returncode==0:break
            require(l.owned('container',tx)['State']['Running'],'coord-clone-transactor-exit');time.sleep(2)
        else:raise ValueError('coord-clone-transactor-readiness')
        mount=('type=volume,source='+l.clones['cutover']+',target=/backup,readonly,volume-nocopy',)
        for role in ('core','platform'):
            l.run_pro('coord-restore-'+role+'-'+l.id,net,'/app/fixture.sh','restore-one',role,mounts=mount,secrets=('datomic_password','pg_ca'))
        r=l.run_pro('coord-restore-proof-'+l.id,net,'/app/fixture.sh','verify-restored','cutover',mounts=mount,secrets=('datomic_password','pg_ca'))
        m=re.findall(rb'^PRO_LAB_INDEPENDENT_RESTORED_SQL_PASS cutover ([0-9]+) ([0-9]+) ([a-f0-9]{64}) ([a-f0-9]{64})$',r.stdout,re.M)
        require(len(m)==1,'coord-native-clone-proof')
        actual=(int(m[0][0]),int(m[0][1]),m[0][2].decode(),m[0][3].decode())
        require(actual[:3]==expected[:3] and v!=l.pgvol and net not in (l.storage,l.clients),'coord-independent-restore-continuity')
        print('PRO_COORDINATOR_INDEPENDENT_SQL_RESTORE_PASS',*actual,flush=True)
        require(backup_fileset(l)==fileset,'coord-backup-bytes-unchanged');return digest({'backupFilesetSha256':fileset,'native':actual,'sqlVolume':v,'postgres':l.owned('container',pg)['Id'],'transactor':l.owned('container',tx)['Id']})
    finally:
        # Keep backup volume and signed proof; stop only exact disposable SQL clone.
        for n in (tx,pg):
            if l.owned('container',n,False):call('stop','-t','10',n,check=False,timeout=20)

def source_descriptor(l):
    a=[]
    for role,src in zip(('prior','candidate'),SOURCES):
        source,tree,version=src;im=inspect('image',l.images[role])
        require(git('rev-parse',source+'^{tree}').decode().strip()==tree and im['Config']['Labels']['odisseu.public-source']==source,'coord-source-pin')
        a.append({'role':role,'source':source,'tree':tree,'version':version,'image':im['Id']})
    require(not git('diff','--name-only',SOURCES[0][0],SOURCES[1][0],'--','migrations','src/clj').strip(),'coord-rollback-schema-drift')
    return {'scope':'synthetic-isolated-lab-only','images':a,'proImage':l.images['jvm'],'proDistributionSha256':'60ac6bc5f04fefb85a5aeef6a5e6c5369c5a880ca6b9f205e00a12719e7bd2dc'}

def offline_candidate(l):
    name='coord-offline-candidate-'+l.id;guard=HERE/'no_whatsapp_guard.cjs'
    call('run','-d','--pull','never','--name',name,'--label',l.label,'--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--tmpfs','/tmp:rw,noexec,nosuid,size=64m,uid=1000,gid=1000','--tmpfs','/app/data:rw,noexec,nosuid,size=16m,uid=1000,gid=1000','--mount','type=bind,source='+str(guard)+',target=/fixture/no-whatsapp.cjs,readonly','-e','WHATSAPP_TRANSPORT=disabled','-e','APP_ENV=staging','-e','POKEMON_RAID_AUTO_TICK=false','-e','NODE_OPTIONS=--require=/fixture/no-whatsapp.cjs',l.images['candidate'])
    try:
        x=l.owned('container',name)
        require(x['Image']==l.images['candidate'] and x['HostConfig']['NetworkMode']=='none' and not x['HostConfig']['PortBindings'] and all(m['Type']=='tmpfs' or m['Destination']=='/fixture/no-whatsapp.cjs' and not m['RW'] for m in x['Mounts']),'coord-offline-isolation')
        deadline=time.monotonic()+45
        while time.monotonic()<deadline:
            r=call('exec',name,'node','scripts/healthcheck.js',check=False,timeout=8)
            if r.returncode==0:
                h=json.loads(r.stdout.decode().splitlines()[-1])
                if h.get('whatsapp')=='DISABLED' and h.get('chromium') is False:break
            time.sleep(.5)
        else:raise ValueError('coord-offline-health')
        logs=call('logs',name).stdout
        require(b'OFFLINE_SMOKE_CONSTRUCTOR_GUARD_ARMED' in logs and b'OFFLINE_SMOKE_WHATSAPP_IMPORT_GUARDED' in logs and b'OFFLINE_SMOKE_WHATSAPP_CONSTRUCTOR_REFUSED' not in logs,'coord-offline-no-wa')
        return digest({'image':x['Image'],'network':'none','whatsapp':'DISABLED','chromium':False,'guard':digest_file(guard)})
    finally:
        call('stop','-t','5',name,check=False,timeout=15);call('rm',name,check=False)
        require(l.owned('container',name,False) is None,'coord-offline-removed')

def config(l):
    fields=('id','label','system','bridge','node','volume','node_data','clones','tags','images','storage','clients','pg','tx','peer','pgvol','state','node_maint','token','maint','started')
    return {**{k:getattr(l,k) for k in fields},'root':str(l.root),'secret_dir':str(l.secret_dir),'pro':str(l.pro)}
def load_lab(q):
    l=object.__new__(ProLab);l.__dict__.update(q)
    for k in ('root','secret_dir','pro'):setattr(l,k,pathlib.Path(getattr(l,k)))
    l.jobs=[];l.token=(l.secret_dir/'bridge_http_token').read_text().strip()
    x=l.owned('container',l.node,False)
    l.current=None if x is None else next((r for r in ('prior','candidate') if l.images[r]==x['Image']),None)
    require(x is None or l.current is not None,'coord-unknown-node');return l

class PhysicalAdapter:
    def __init__(self,l,root,p,case,descriptor):
        self.l=l;self.root=root;self.p=p;self.case=case;self.desc=descriptor
        self.effects=root/'effects';private_dir(self.effects)
        self.old=read(root/'original.json');self.storage=self.old['storageIdentitySha256']
        self.old_token=self.old['token']
    def record(self,phase,e):put(self.effects/(phase+'.json'),e)
    def old_effect(self,phase):
        x=self.effects/(phase+'.json');return read(x) if x.exists() else None
    def identity(self,native=False):
        l=self.l
        pg=l.owned('container',l.pg);tx=l.owned('container',l.tx);peer=l.owned('container',l.peer)
        for x in (pg,tx,peer):require(x['State']['Running'] and not x['HostConfig']['PortBindings'],'coord-exact-storage-holder')
        l.owned('volume',l.pgvol)
        ids={'pg':pg['Id'],'tx':tx['Id'],'peer':peer['Id'],'volume':l.pgvol,'native':native_identity(l) if native else self.old['native']}
        require(digest(ids)==self.storage,'coord-storage-continuity')
        return self.storage
    def revalidate(self,p,history):
        require(p==self.p and boot_id()==self.old['bootId'],'coord-pinned-host')
        self.identity()
        require(digest(self.desc)==p['artifactSha256'],'coord-artifact-binding')
        if 'fence-prior' in history:
            require(inspect('container',self.old['node'],False) is None and inspect('container',self.old['bridge'],False) is None,'coord-prior-fence-reappeared')
        if 'checkpoint-backup' in history:require(self.old_effect('checkpoint-backup')==history['checkpoint-backup'],'coord-checkpoint-readback')
    def budget(self,reserve=True):
        d=read(self.root/'outage.json')
        require(d['bootId']==boot_id(),'coord-boot-change')
        left=(d['deadlineNs']-time.monotonic_ns())/1e9
        require(left>(RESERVE if reserve else 0),'coord-rollback-reserve')
        return left
    def node(self):return self.l.owned('container',self.l.node,False)
    def current(self,r):
        x=self.node();return x is not None and x['Image']==self.l.images[r]
    def stale_denied(self,token=None):
        l=self.l
        # HTTP token was synthetic, and is only passed into the exact bridge
        # process as a local read-only proof. Never emit it or raw responses.
        script='curl -sS -m 5 -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $1" "http://127.0.0.1:18090/v1/trainer?chatId=single-host-lab-prior-chat&playerId=single-host-lab-prior-player"'
        r=call('exec',l.bridge,'sh','-c',script,'fixture',self.old_token if token is None else token,check=False)
        require(r.returncode==0 and r.stdout==b'401','coord-revoked-old-http-token')
    def rotate_bridge(self):
        l=self.l
        require(self.node() is None,'coord-rotate-with-node')
        if l.owned('container',l.bridge,False):l.stop_bridge()
        tok=secrets.token_hex(32);tmp=l.secret_dir/('.new-'+secrets.token_hex(8))
        private_write(tmp,(tok+'\n').encode());tmp.chmod(0o444)
        os.replace(tmp,l.secret_dir/'bridge_http_token');sync(l.secret_dir);l.token=tok
        require(tok!=self.old_token,'coord-new-credential')
    def ready(self,r,readback):
        l=self.l
        require(self.current(r) and l.node_state(r)['State']['Running'],'coord-exact-ready-node')
        l.wait_node(r,deadline_seconds=15)
        l.node_phase('open');l.phase('open');l.client(readback)
        self.identity(native=True)
        return {'activeSourceSha':self.p['priorSourceSha' if r=='prior' else 'candidateSourceSha'],'activeImageDigest':l.images[r],
                'writerExclusive':True,'whatsappReady':False,'httpOnlyReady':True,'readinessMode':'http-only','databaseReady':True,'nodeReady':True,'storageIdentitySha256':self.storage}
    def fence_evidence(self):
        l=self.l
        require(inspect('container',self.old['node'],False) is None and inspect('container',self.old['bridge'],False) is None,'coord-old-holder-absent')
        return {'priorStopped':True,'priorNetworkDetached':True,'priorCredentialRevoked':True,'priorVolumeUnavailable':True,'noActiveWriter':True}
    def activate_evidence(self):
        l=self.l
        require(self.current('candidate'),'coord-candidate-absent')
        self.fence_evidence();l.phase('frozen');self.stale_denied()
        # A genuine immediate exit is an observed activated container too;
        # verify-ready classifies the health refusal and performs rollback.
        l.node_state('candidate')
        return {**{k:self.p[k] for k in ('candidateSourceSha','candidateImageDigest')},
                **{k:v for k,v in self.fence_evidence().items() if k!='noActiveWriter'},
                'candidateExclusiveCredential':True,'candidateNetworkExact':True,'storageIdentitySha256':self.storage}
    def observe(self,phase,p,history):
        l=self.l;e=self.old_effect(phase)
        if phase=='activate-candidate' and e is None and self.current('candidate'):
            # Systemd crash AFTER exact Docker effect but BEFORE durable phase
            # receipt. No create/start replay. Re-observe all immutable pins.
            e=self.activate_evidence();print('PRO_COORDINATOR_ACTIVATION_RECONCILED_NO_REPLAY',self.node()['Id'],flush=True);return 'complete',e
        if e is None:
            if phase=='drain' and (self.root/'outage.json').exists():return 'unknown',None
            if phase=='checkpoint-backup' and l.owned('volume','pro-lab-backup-cutover-'+l.id,False):return 'unknown',None
            if phase=='fence-prior' and not self.current('prior'):return 'unknown',None
            if phase=='verify-ready' and self.current('candidate') and l.maintenance('status')['phase']!='frozen':return 'unknown',None
            return 'absent',None
        if phase=='preflight':require(self.current('prior') and l.phase('open'),'coord-preflight-prior')
        elif phase=='drain':l.node_phase('quiescent');l.phase('frozen')
        elif phase=='checkpoint-backup':require(l.owned('volume','pro-lab-backup-cutover-'+l.id),'coord-backup-volume')
        elif phase=='fence-prior':require(not self.node() and not l.owned('container',l.bridge,False),'coord-fence-physical')
        elif phase=='stage-candidate':require(not self.node() and not l.volume_users(l.node_data),'coord-staged-no-holder')
        elif phase=='activate-candidate':require(self.activate_evidence()==e,'coord-activation-readback')
        elif phase in ('verify-ready','rollback'):
            live=self.ready('candidate' if phase=='verify-ready' else 'prior','candidate-readback' if phase=='verify-ready' else 'prior-only')
            require(all(e[k]==v for k,v in live.items()),'coord-terminal-actual-readback')
        return 'complete',e
    def apply(self,phase,p,history):
        l=self.l
        if phase=='preflight':
            require(self.current('prior') and digest(source_descriptor(l))==p['artifactSha256'],'coord-preflight-artifact')
            l.wait_node('prior',15);l.phase('open');l.node_phase('open');l.client('prior-only')
            offline=offline_candidate(l);e={'artifactVerified':True,'sourceRetired':True,'storageIdentitySha256':self.identity(True),'schemaPolicyVerified':True,'priorReady':True,'runtimeIdentitySha256':digest(self.old['node']),'provenanceSha256':digest(self.desc['images']),'buildReceiptSha256':digest(self.desc),'offlineProofSha256':offline,**{k:p[k] for k in ('artifactSha256','schemaPolicySha256','hostEnrollmentSha256','candidateImageDigest')}}
        elif phase=='drain':
            put(self.root/'outage.json',{'startedNs':time.monotonic_ns(),'deadlineNs':time.monotonic_ns()+TOTAL*1000000000,'bootId':boot_id()})
            l.freeze();l.client('frozen');e={'priorDrained':True,'activeWrites':0,'failedWrites':0}
        elif phase=='checkpoint-backup':
            self.budget();before=l.snapshot('cutover',allow_frozen=True)
            proof=backup_restore(l,before);self.identity(True);l.node_phase('quiescent');l.phase('frozen')
            e={'checkpointSha256':digest(before),'backupSha256':proof,'verifiedRestore':True,'storageIdentitySha256':self.storage,'schemaRollbackSafe':True};self.budget()
        elif phase=='fence-prior':
            self.budget();l.stop_node();self.rotate_bridge();e=self.fence_evidence()
        elif phase=='stage-candidate':
            self.budget();require(inspect('image',l.images['candidate'])['Id']==p['candidateImageDigest'] and self.node() is None and not l.volume_users(l.node_data),'coord-stage-pinned')
            e={**{k:p[k] for k in ('candidateSourceSha','candidateImageDigest')},'candidateStopped':True,'candidateNetworkDenied':True,'candidateCredentialAbsent':True,'candidateVolumeUnavailable':True}
        elif phase=='activate-candidate':
            self.budget();require(self.node() is None,'coord-no-replay-activation')
            l.start_bridge();l.refreeze_after_restart();self.stale_denied()
            kind='normal' if self.case=='success' else 'startup-exit' if self.case=='startup-exit' else 'never-ready'
            cid=l.fault_candidate(kind);print('PRO_COORDINATOR_CANDIDATE_EFFECT',cid,flush=True)
            if self.case=='executor-kill':
                # No phase-complete marker or signed outcome was written yet.
                # Exact same systemd service restarts and reobserves candidate.
                os.kill(os.getpid(),signal.SIGKILL)
            e=self.activate_evidence()
        elif phase=='verify-ready':
            left=self.budget();require(self.current('candidate'),'coord-verify-candidate')
            # 503 startup remains pending; expired readiness reserves rollback.
            l.wait_node('candidate',deadline_seconds=max(1,min(15,int(left-RESERVE))))
            l.node_phase('quiescent');l.phase('frozen');l.client('frozen');l.resume();l.client('candidate')
            e=self.ready('candidate','candidate-readback')
        elif phase=='rollback':
            require(self.rollback_possible(p,history),'coord-rollback-refused')
            self.budget(False);x=self.node()
            if x:
                if self.current('candidate'):
                    if l.maintenance('status')['phase']=='open':l.freeze();l.stop_node()
                    else:
                        l.phase('frozen');require(x['Image']==p['candidateImageDigest'],'coord-rollback-candidate-image')
                        if x['State']['Running']:call('kill','--signal','KILL',l.node,timeout=10)
                        require(not l.node_state('candidate')['State']['Running'],'coord-candidate-fenced')
                        call('rm',l.node);l.current=None
                else:raise ValueError('coord-rollback-unexpected-prior')
            require(self.node() is None and not l.volume_users(l.node_data),'coord-rollback-no-candidate')
            revoked=l.token;self.rotate_bridge();l.start_bridge();l.refreeze_after_restart();self.stale_denied(revoked);self.stale_denied()
            l.start_node('prior',deadline_seconds=30);l.node_phase('quiescent');l.client('frozen');l.resume()
            e={**self.ready('prior','prior-only'),'candidateStopped':True,'candidateNetworkDetached':True,'candidateCredentialRevoked':True,'candidateVolumeUnavailable':True,'schemaRollbackSafe':True}
            self.budget(False)
        else:raise ValueError('coord-phase')
        self.record(phase,e)
    def rollback_possible(self,p,history):
        try:
            self.budget(False);self.identity()
            return 'checkpoint-backup' in history and history['checkpoint-backup']['verifiedRestore'] is True and history['checkpoint-backup']['schemaRollbackSafe'] is True and not self.current('prior')
        except Exception:return False
    def preserve_safe_state(self,p,history):
        # Unknown production equivalent would stay fenced; this is an isolated
        # actual fixture only. Never reopen a gate or rewrite storage on refusal.
        l=self.l
        if self.current('candidate'):
            require(l.maintenance('status')['phase']=='frozen','coord-preserve-unknown-open')
            x=l.node_state('candidate')
            if x['State']['Running']:call('kill','--signal','KILL',l.node,timeout=15)

def worker(root):
    scope();root=pathlib.Path(root);private_dir(root)
    raw=read(root/'config.json');l=load_lab(raw['lab']);p=raw['plan'];case=raw['case'];require(case in CASES,'coord-case')
    own=load_key(root/'owner.key');rt=load_key(root/'root.key')
    a=PhysicalAdapter(l,root,p,case,raw['descriptor'])
    result=Coordinator(root/'journal',a,own.public_key(),rt,lab_only=True).run(p,raw['ownerEnvelope'])
    print('PRO_COORDINATOR_WORKER_TERMINAL',case,result['outcome'],flush=True)

def systemd_run(root,unit):
    # Restart the actual same program/case after SIGKILL. No external browser,
    # Mac, websocket or owner call is needed. Test fixture only; no host install.
    cmd=['systemd-run','--unit',unit,'--wait','--collect','--working-directory',str(pathlib.Path(__file__).resolve().parents[2]),'--property=Restart=on-failure','--property=RestartSec=1s','--property=StartLimitBurst=2','--property=StartLimitIntervalSec=1000','--property=RestartPreventExitStatus=2','--property=RuntimeMaxSec=420','--property=TimeoutStopSec=10s']
    for name in ('CI','GITHUB_ACTIONS','RUNNER_ENVIRONMENT','GITHUB_REF','ODISSEU_PRO_COORDINATOR_LAB_ONLY'):
        cmd+=['--setenv',name+'='+os.environ[name]]
    cmd+=['/usr/bin/python3','-B',str(pathlib.Path(__file__).resolve()),'worker',str(root)]
    r=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=480,check=False)
    # Print only fixed sanitized marker lines from local fixture journal.
    q=subprocess.run(['journalctl','--unit',unit,'--no-pager','--output','cat'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15,check=False)
    markers=re.findall(rb'^PRO_COORDINATOR_(?:CANDIDATE_EFFECT [a-f0-9]{64}|ACTIVATION_RECONCILED_NO_REPLAY [a-f0-9]{64}|WORKER_TERMINAL (?:success|startup-exit|never-ready|executor-kill) (?:ready|rolled-back|refused)|INDEPENDENT_SQL_RESTORE_PASS [0-9]+ [0-9]+ [a-f0-9]{64} [a-f0-9]{64}|WORKER_REFUSED [A-Za-z0-9_-]+.*)$',q.stdout,re.M)
    for m in markers:print(m.decode(),flush=True)
    require(r.returncode==0,'coord-systemd-worker-status')
    return markers

def case_run(base,builder,case):
    root=base/case;root.mkdir(mode=0o700);runtime=root/'runtime';runtime.mkdir(mode=0o700)
    l=ProLab(runtime);l.images=builder.images.copy();l.pro=builder.pro
    # Independent runtime label; shared immutable public build IDs are pinned
    # by source descriptor. Runtime never re-tags/rebuilds.
    try:
        l.setup_runtime();l.start_node('prior');l.phase('open');l.node_phase('open');l.client('initial')
        native=native_identity(l)
        old={'bootId':boot_id(),'node':l.node_state('prior')['Id'],'bridge':l.bridge_state()['Id'],'native':native,'token':l.token}
        old['storageIdentitySha256']=digest({'pg':l.owned('container',l.pg)['Id'],'tx':l.owned('container',l.tx)['Id'],'peer':l.owned('container',l.peer)['Id'],'volume':l.pgvol,'native':native})
        desc=source_descriptor(l);schema=digest({'sameJvmGitTree':git('rev-parse',SOURCES[0][0]+':src/clj').decode().strip(),'sameMigrationsGitTree':git('rev-parse',SOURCES[0][0]+':migrations').decode().strip()})
        at=int(time.time());p={'protocol':LAB_PROTOCOL,'operationId':secrets.token_hex(32),'hostEnrollmentSha256':digest({'scope':'synthetic-isolated-lab-only','case':case,'id':l.id}),'priorSourceSha':SOURCES[0][0],'priorImageDigest':l.images['prior'],'candidateSourceSha':SOURCES[1][0],'artifactSha256':digest(desc),'candidateImageDigest':l.images['candidate'],'schemaPolicySha256':schema,'createdAt':at,'expiresAt':at+1800}
        own=Ed25519PrivateKey.generate();rt=Ed25519PrivateKey.generate()
        owner=seal({'protocol':LAB_PROTOCOL+'-owner','action':'deploy-reviewed-artifact','planSha256':digest(p),'operationId':p['operationId'],'approvedAt':at,'expiresAt':at+1800},own)
        for d in ('effects','journal'):(root/d).mkdir(mode=0o700)
        private_write(root/'owner.key',key_raw(own));private_write(root/'root.key',key_raw(rt))
        put(root/'original.json',old);put(root/'config.json',{'lab':config(l),'plan':p,'ownerEnvelope':owner,'case':case,'descriptor':desc})
        unit='odisseu-pro-coord-lab-'+l.id
        markers=systemd_run(root,unit)
        # Reopen verified root journal and compare immutable effect count, not
        # merely shell status. Delayed relay after systemd exit is intentional.
        with Journal(root/'journal',p,owner,own.public_key(),rt,lambda:int(time.time()),lab_only=True) as j:
            rows=j.rows
            last=rows[-1]['evidence'];expected='ready' if case=='success' else 'rolled-back'
            require(last['outcome']==expected and last['whatsappReady'] is False and last['httpOnlyReady'] is True,'coord-case-terminal')
            require(sum(r['envelope']['payload']['phase']=='activate-candidate' and r['envelope']['payload']['event']=='intent' for r in rows)==1,'coord-single-activation-intent')
            require(any(r['envelope']['payload']['phase']=='checkpoint-backup' and r['envelope']['payload']['event']=='complete' and r['evidence']['verifiedRestore'] is True for r in rows),'coord-actual-restore-receipt')
            saved=digest(rows)
        if case=='executor-kill':
            effects=[m for m in markers if m.startswith(b'PRO_COORDINATOR_CANDIDATE_EFFECT ')]
            recovered=[m for m in markers if m.startswith(b'PRO_COORDINATOR_ACTIVATION_RECONCILED_NO_REPLAY ')]
            require(len(effects)==len(recovered)==1 and effects[0].split()[-1]==recovered[0].split()[-1],'coord-systemd-exact-crash-reconcile')
        live=load_lab(read(root/'config.json')['lab'])
        a=PhysicalAdapter(live,root,p,case,desc)
        # Reopening terminal must not perform another effect. Independently
        # read actual current holder, native database identity and app data.
        result=Coordinator(root/'journal',a,own.public_key(),rt,lab_only=True).run(p,owner)
        require(result==last,'coord-terminal-no-replay')
        with Journal(root/'journal',p,owner,own.public_key(),rt,lambda:int(time.time()),lab_only=True) as j:require(digest(j.rows)==saved,'coord-event-no-replay')
        a.ready('candidate' if case=='success' else 'prior','candidate-readback' if case=='success' else 'prior-only')
        outage=read(root/'outage.json');elapsed=(time.monotonic_ns()-outage['startedNs'])/1e9
        require(elapsed<TOTAL,'coord-lab-outage-budget')
        print('PRO_COORDINATOR_CASE_PASS',case,last['outcome'],round(elapsed,3),len(rows),flush=True)
        wire={'scope':'synthetic-isolated-lab-only','realWhatsApp':False,'liveSite':False,'cases':[{'outcome':last['outcome'],'plan':p,'ownerEnvelope':owner,'ownerPublicSpki':pub_spki(own),'rootPublicSpki':pub_spki(rt),'events':rows}]}
        # All envelopes/public keys are synthetic and scoped to this distinct
        # protocol. No private keys, tokens, session or runtime paths.
        print('PRO_COORDINATOR_LAB_PUBLIC_ROWS',base64.b64encode(canonical(wire)).decode(),flush=True)
    finally:cleanup_case(l)

def main():
    scope()
    # Git checkout is runner-owned but this isolated root service must resolve
    # the exact reviewed checkout only; no broad global safe.directory.
    repo=pathlib.Path(__file__).resolve().parents[2];os.chdir(repo)
    os.environ.update(GIT_CONFIG_COUNT='1',GIT_CONFIG_KEY_0='safe.directory',GIT_CONFIG_VALUE_0=str(repo))
    if len(sys.argv)==3 and sys.argv[1]=='worker':
        worker(sys.argv[2]);return
    require(len(sys.argv)==1,'coord-entry-args')
    subprocess.run(['node','--test',str(HERE/'supervisor_diagnostic_lab.test.cjs')],check=True,timeout=30)
    with tempfile.TemporaryDirectory(prefix='odisseu-pro-coordinator-lab-') as td:
        base=pathlib.Path(td);broot=base/'builder';broot.mkdir(mode=0o700);builder=ProLab(broot)
        try:
            builder.build('prior',*SOURCES[0]);builder.build('candidate',*SOURCES[1]);builder.build_pro()
            from pro_steady_recovery_lab import steady_case
            steady_case(base,builder,scope,native_identity,boot_id,cleanup_case)
            for case in CASES:case_run(base,builder,case)
            print('PRO_COORDINATOR_ACTUAL_DOCKER_SYSTEMD_NATIVE_RESTORE_PASS',flush=True)
        finally:
            # Only reviewed builder images, never any host images.
            for t in builder.tags.values():
                if builder.owned('image',t,False):call('image','rm',t,check=False)
if __name__=='__main__':
    try:main()
    except Exception as e:
        import traceback
        why=str(e) if isinstance(e,ValueError) and re.fullmatch('[a-z][a-z0-9-]{1,100}',str(e)) else type(e).__name__
        print('PRO_COORDINATOR_WORKER_REFUSED',why,[(pathlib.Path(f.filename).name,f.lineno,f.name) for f in traceback.extract_tb(e.__traceback__)][-8:],flush=True)
        raise SystemExit(2)
