"""Real disposable image replacement through Coordinator; CI only.

Two fixture Node images (different immutable IDs), real PostgreSQL storage,
one fake session volume, isolated network, zero WhatsApp browser/client.
"""
import contextlib, json, os, pathlib, re, secrets, signal, subprocess,tempfile,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from contract import *
from orchestrator import Coordinator,poll_health

D=['docker','--host','unix:///var/run/docker.sock']
PG=os.getenv('ODISSEU_LAB_POSTGRES_IMAGE','postgres:17-bookworm')
BASE=os.getenv('ODISSEU_LAB_NODE_IMAGE','node:22-bookworm-slim')
def call(*args,check=True,input=None,timeout=60):
    return subprocess.run(D+list(args),input=input,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,check=check)
def inspect(kind,ref,required=True):
    r=call(kind,'inspect',ref,check=False)
    if r.returncode:
        require(not required,'lab-inspect-missing');return None
    x=json.loads(r.stdout);require(len(x)==1,'lab-inspect-inventory');return x[0]
def image_id(ref):return inspect('image',ref)['Id']

class Lab:
    def __init__(self,root,fail=False,crash=False):
        self.root=pathlib.Path(root);self.id=secrets.token_hex(8);self.label='odisseu.single-host.image-lab='+self.id
        self.net='odisseu-lab-net-'+self.id;self.db='odisseu-lab-db-'+self.id
        self.vol='odisseu-lab-db-vol-'+self.id;self.session='odisseu-lab-session-'+self.id
        self.names={r:'odisseu-lab-'+r+'-'+self.id for r in ('prior','candidate')};self.tags={r:'odisseu-single-host-app-lab:'+self.id+'-'+r for r in self.names}
        self.passwords={r:secrets.token_hex(24) for r in self.names};self.admin=secrets.token_hex(24);self.fail=fail;self.crash=crash
        self.artifact=canonical({'kind':'synthetic-offline-app','release':'candidate','offlineAppSha256':sha(pathlib.Path(__file__).with_name('offline_app.cjs').read_bytes())})
        self.schema=canonical({'mode':'fixture-unchanged-schema','rollbackCompatible':True})
        self.owner=Ed25519PrivateKey.generate();self.signer=Ed25519PrivateKey.generate()
        self.startup503={'prior':0,'candidate':0};self.journal=self.root/'journal';self.journal.mkdir(mode=0o700)
    def owned(self,kind,name,required=True):
        x=inspect(kind,name,required)
        if x is None:return None
        labels=x.get('Labels') or x.get('Config',{}).get('Labels') or {}
        require(labels.get('odisseu.single-host.image-lab')==self.id,'lab-resource-label')
        return x
    def setup(self):
        # Build known-good image once; its runtime contains only Node, public
        # postgres client and the exact offline fixture, never WhatsApp.
        prior=self.root/'prior-build';prior.mkdir()
        (prior/'offline_app.cjs').write_bytes(pathlib.Path(__file__).with_name('offline_app.cjs').read_bytes())
        (prior/'release.json').write_bytes(canonical({'release':'prior'}))
        (prior/'Dockerfile').write_text('FROM '+BASE+'\nRUN apt-get update && apt-get install -y --no-install-recommends postgresql-client && rm -rf /var/lib/apt/lists/*\nWORKDIR /app\nCOPY --chown=1000:1000 offline_app.cjs release.json /app/\nUSER 1000:1000\nCMD ["node","/app/offline_app.cjs"]\n')
        call('build','--pull=false','--label',self.label,'-t',self.tags['prior'],str(prior),timeout=600)
        cand=self.root/'candidate-build';cand.mkdir();(cand/'release.json').write_bytes(canonical({'release':'candidate'}))
        (cand/'Dockerfile').write_text('FROM '+self.tags['prior']+'\nCOPY --chown=1000:1000 release.json /app/release.json\n')
        call('build','--pull=false','--network=none','--label',self.label,'-t',self.tags['candidate'],str(cand),timeout=120)
        self.images={r:image_id(tag) for r,tag in self.tags.items()}
        a=self.owned('image',self.tags['prior']);b=self.owned('image',self.tags['candidate'])
        require(a['Id']!=b['Id'] and b['RootFS']['Layers'][:-1]==a['RootFS']['Layers'] and a['Config']['Cmd']==b['Config']['Cmd'] and a['Config']['User']==b['Config']['User']=='1000:1000','lab-immutable-copy-only-image')
        call('network','create','--internal','--label',self.label,self.net)
        for v in (self.vol,self.session):call('volume','create','--label',self.label,v)
        call('run','-d','--pull','never','--name',self.db,'--label',self.label,'--network',self.net,'-e','POSTGRES_PASSWORD='+self.admin,'--mount','type=volume,source='+self.vol+',target=/var/lib/postgresql/data',PG)
        deadline=time.monotonic()+90
        while call('exec',self.db,'pg_isready','-U','postgres',check=False).returncode:
            require(time.monotonic()<deadline,'lab-db-startup');time.sleep(.5)
        self.sql('CREATE TABLE lab_events(id SERIAL PRIMARY KEY,value TEXT NOT NULL); INSERT INTO lab_events(value) VALUES (\'seed\');')
        for r,pw in self.passwords.items():
            self.sql(f"CREATE ROLE lab_{r} NOLOGIN PASSWORD '{pw}'; GRANT CONNECT ON DATABASE postgres TO lab_{r}; GRANT SELECT,INSERT ON lab_events TO lab_{r}; GRANT USAGE,SELECT ON SEQUENCE lab_events_id_seq TO lab_{r};")
        # Initialize the synthetic session volume using a disposable no-network
        # container, no real browser auth path. Remove initializer on completion.
        initializer='odisseu-lab-session-init-'+self.id
        call('run','--rm','--pull','never','--name',initializer,'--label',self.label,'--network','none','--user','0:0','--mount','type=volume,source='+self.session+',target=/fixture-session',BASE,'sh','-c','chown 1000:1000 /fixture-session && chmod 700 /fixture-session')
        self.start('prior');self.wait_ready('prior');self.initial_session=self.session_bytes('prior')
        self.storage=self.storage_identity()
        now=int(time.time());self.p={'protocol':PROTOCOL,'operationId':secrets.token_hex(32),'hostEnrollmentSha256':digest({'fixture':self.id}),'priorSourceSha':'a'*40,'candidateSourceSha':'b'*40,'artifactSha256':sha(self.artifact),'priorImageDigest':self.images['prior'],'candidateImageDigest':self.images['candidate'],'schemaPolicySha256':sha(self.schema),'createdAt':now,'expiresAt':now+1800}
        self.ap=seal({'protocol':PROTOCOL+'-owner','action':'deploy-reviewed-artifact','operationId':self.p['operationId'],'planSha256':digest(self.p),'approvedAt':now,'expiresAt':now+1800},self.owner)
    def sql(self,statement,db='postgres'):
        self.owned('container',self.db)
        return call('exec','-i',self.db,'psql','-U','postgres','-d',db,'-X','-v','ON_ERROR_STOP=1','-At',input=statement.encode()).stdout.strip()
    def rows(self,db='postgres'):
        return self.sql('SELECT id::text || \':\' || value FROM lab_events ORDER BY id;',db).decode().splitlines()
    def role(self,r):
        return self.sql(f"SELECT rolcanlogin::text || ':' || (SELECT count(*) FROM pg_stat_activity WHERE usename='lab_{r}')::text FROM pg_roles WHERE rolname='lab_{r}';").decode()
    def storage_identity(self):
        p=self.owned('volume',self.vol);s=self.owned('volume',self.session);db=self.owned('container',self.db)
        require(any(m.get('Name')==self.vol and m['Destination']=='/var/lib/postgresql/data' for m in db['Mounts']),'lab-exact-db-volume')
        # PostgreSQL cluster system identifier and exact Docker IDs and volume names.
        system=self.sql('SELECT system_identifier::text FROM pg_control_system();').decode()
        return digest({'db':db['Id'],'dataVolume':p['Name'],'sessionVolume':s['Name'],'databaseSystem':system})
    def members(self,expected):
        n=self.owned('network',self.net);require(n['Internal'] is True and {x['Name'] for x in (n.get('Containers') or {}).values()}==set(expected),'lab-private-network-members')
    def holder(self,r,required=True):
        x=self.owned('container',self.names[r],required)
        if x is None:return None
        require(x['Image']==self.images[r] and x['Config']['User']=='1000:1000' and x['HostConfig']['Privileged'] is False and x['HostConfig']['ReadonlyRootfs'] is True and not x['HostConfig']['PortBindings'] and not x['HostConfig']['Binds'] and x['HostConfig']['CapDrop']==['ALL'],'lab-exact-holder-security')
        require(len(x['Mounts'])==1 and x['Mounts'][0]['Name']==self.session and x['Mounts'][0]['Destination']=='/fixture-session','lab-only-session-volume')
        require('WHATSAPP_TRANSPORT=disabled' in x['Config']['Env'] and 'ODISSEU_LAB_ONLY=1' in x['Config']['Env'],'lab-transport-disabled')
        return x
    def active(self,r):
        x=self.holder(r,False)
        if x is None or not x['State']['Running']:return False
        other='candidate' if r=='prior' else 'prior'
        require(self.holder(other,False) is None,'lab-two-holders')
        self.members([self.db,self.names[r]])
        require(self.role(other)=='false:0' and self.role(r).split(':')[0]=='true','lab-exclusive-role')
        # Actual Docker attachment inventory: only this exact holder mounts session.
        ids=call('ps','-aq','--filter','volume='+self.session).stdout.decode().split()
        require(ids==[x['Id'][:12]] or len(ids)==1 and inspect('container',ids[0])['Id']==x['Id'],'lab-exclusive-session-mount')
        return True
    def session_bytes(self,r):
        self.holder(r);raw=call('exec',self.names[r],'cat','/fixture-session/state.json').stdout
        require(raw==b'{"synthetic":true,"sequence":1}','lab-session-marker');return raw
    def request(self,r,path,method='GET'):
        self.holder(r)
        script="const h=require('node:http');const q=h.request({host:'127.0.0.1',port:3001,path:process.argv[1],method:process.argv[2],timeout:5000},r=>{let s='';r.on('data',x=>s+=x);r.on('end',()=>console.log(JSON.stringify([r.statusCode,JSON.parse(s)])));});q.on('error',()=>process.exit(4));q.on('timeout',()=>q.destroy());q.end();"
        rr=call('exec',self.names[r],'node','-e',script,path,method,check=False,timeout=15)
        if rr.returncode:return 503,{'status':'startup'}
        return tuple(json.loads(rr.stdout))
    def wait_ready(self,r):
        def poll():
            status,h=self.request(r,'/health')
            if status==503:self.startup503[r]+=1
            return status,h
        h=poll_health(poll,time.monotonic()+30)
        require(h=={'nodeReady':True,'databaseReady':True,'fixtureTransport':'SIMULATED_READY','whatsappTransport':'disabled','release':r,'sessionSynthetic':True} and self.active(r),'lab-simulated-readiness')
        return h
    def start(self,r):
        other='candidate' if r=='prior' else 'prior'
        self.members([self.db]);require(self.holder(other,False) is None and self.holder(r,False) is None and self.role(other)=='false:0' and self.role(r)=='false:0','lab-no-prior-authority')
        call('create','--pull','never','--name',self.names[r],'--label',self.label,'--network',self.net,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--mount','type=volume,source='+self.session+',target=/fixture-session','-e','ODISSEU_LAB_ONLY=1','-e','WHATSAPP_TRANSPORT=disabled','-e','PGHOST='+self.db,'-e','PGUSER=lab_'+r,'-e','PGDATABASE=postgres','-e','PGPASSWORD='+self.passwords[r],'-e','ODISSEU_LAB_HEALTH_FAIL='+('1' if self.fail and r=='candidate' else '0'),self.images[r])
        self.holder(r);call('start',self.names[r]);self.members([self.db,self.names[r]])
        self.sql(f'ALTER ROLE lab_{r} LOGIN;');require(self.active(r),'lab-start-exclusion')
    def fence(self,r):
        self.holder(r);self.sql(f"ALTER ROLE lab_{r} NOLOGIN; SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename='lab_{r}';")
        require(self.role(r)=='false:0','lab-credential-revocation')
        # Actual stale capability denial before removing the holder.
        refused=call('exec',self.names[r],'psql','-X','-At','-c','SELECT 1;',check=False);require(refused.returncode!=0,'lab-stale-credential-still-works')
        call('network','disconnect',self.net,self.names[r]);call('stop','-t','10',self.names[r]);x=self.holder(r);require(not x['State']['Running'],'lab-holder-still-running')
        call('rm',self.names[r]);require(self.holder(r,False) is None,'lab-holder-removal');self.members([self.db])
    def backup(self):
        path=self.root/'backup.dump';require(not path.exists(),'lab-backup-exists')
        dump=call('exec',self.db,'pg_dump','-U','postgres','-d','postgres','-Fc','--table=lab_events').stdout
        require(0<len(dump)<1048576,'lab-backup-size')
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,'wb') as f:f.write(dump);f.flush();os.fsync(f.fileno())
        self.sql('CREATE DATABASE lab_restore;')
        call('exec','-i',self.db,'pg_restore','-U','postgres','-d','lab_restore','--no-owner','--exit-on-error',input=dump)
        require(self.rows()==self.rows('lab_restore'),'lab-backup-restore-parity')
    def backup_evidence(self):
        p=self.root/'backup.dump'
        if not p.exists():return None
        old=self.rows('lab_restore');require(old==self.rows(),'lab-checkpoint-drift')
        return {'checkpointSha256':digest(old),'backupSha256':sha(p.read_bytes()),'verifiedRestore':True,'storageIdentitySha256':self.storage,'schemaRollbackSafe':True}
    def revalidate(self,p,history):
        require(p==self.p and self.storage_identity()==self.storage,'lab-storage-drift')
    def ready_evidence(self,r):
        self.wait_ready(r)
        return {'activeSourceSha':self.p['priorSourceSha' if r=='prior' else 'candidateSourceSha'],'activeImageDigest':self.images[r],'writerExclusive':self.active(r),'whatsappReady':True,'databaseReady':True,'nodeReady':True,'storageIdentitySha256':self.storage}
    def observe(self,phase,p,history):
        c=p['candidateImageDigest'];a={'candidateSourceSha':p['candidateSourceSha'],'candidateImageDigest':c}
        fence={'priorStopped':True,'priorNetworkDetached':True,'priorCredentialRevoked':True,'priorVolumeUnavailable':True}
        if phase=='preflight':
            require(self.active('prior') and sha(self.artifact)==p['artifactSha256'] and sha(self.schema)==p['schemaPolicySha256'],'lab-preflight')
            self.wait_ready('prior')
            return 'complete',{'artifactVerified':True,'sourceRetired':True,'storageIdentitySha256':self.storage,'schemaPolicyVerified':True,'priorReady':True,'runtimeIdentitySha256':digest({'container':self.holder('prior')['Id'],'image':self.images['prior']}),'provenanceSha256':digest({'fixture':self.artifact.decode()}),'buildReceiptSha256':digest(self.images),'offlineProofSha256':digest({'transport':'disabled'}),'artifactSha256':p['artifactSha256'],'schemaPolicySha256':p['schemaPolicySha256'],'hostEnrollmentSha256':p['hostEnrollmentSha256'],'candidateImageDigest':c}
        if phase=='drain':
            code,s=self.request('prior','/status')
            if code==200 and s['drained']:return 'complete',{'priorDrained':True,'activeWrites':s['activeWrites'],'failedWrites':s['failedWrites']}
            return 'absent',None
        if phase=='checkpoint-backup':
            e=self.backup_evidence();return ('complete',e) if e else ('absent',None)
        if phase=='fence-prior':
            if self.holder('prior',False) is not None:return 'absent',None
            self.members([self.db]);require(self.role('prior')=='false:0','lab-fence-proof')
            return 'complete',{**fence,'noActiveWriter':True}
        if phase=='stage-candidate':
            self.members([self.db]);require(self.holder('candidate',False) is None and self.role('candidate')=='false:0' and image_id(self.tags['candidate'])==c,'lab-stage-proof')
            return 'complete',{**a,'candidateStopped':True,'candidateNetworkDenied':True,'candidateCredentialAbsent':True,'candidateVolumeUnavailable':True}
        if phase=='activate-candidate':
            if not self.active('candidate'):return 'absent',None
            return 'complete',{**a,**fence,'candidateExclusiveCredential':True,'candidateNetworkExact':True,'storageIdentitySha256':self.storage}
        if phase=='verify-ready':
            return 'complete',self.ready_evidence('candidate')
        if phase=='rollback':
            if not self.active('prior'):return 'absent',None
            return 'complete',{**self.ready_evidence('prior'),'candidateStopped':True,'candidateNetworkDetached':True,'candidateCredentialRevoked':True,'candidateVolumeUnavailable':True,'schemaRollbackSafe':True}
        raise ValueError('lab-phase')
    def apply(self,phase,p,history):
        if phase=='drain':require(self.request('prior','/drain','POST')[0]==200,'lab-drain-refused')
        elif phase=='checkpoint-backup':self.backup()
        elif phase=='fence-prior':self.fence('prior')
        elif phase=='activate-candidate':
            self.start('candidate')
            # Prove a write under the new exact image before a simulated
            # health refusal; rollback must retain it on the same database.
            deadline=time.monotonic()+20
            while self.request('candidate','/write','POST')[0]!=200:
                require(time.monotonic()<deadline,'lab-candidate-write');time.sleep(.2)
            if self.crash:os.kill(os.getpid(),signal.SIGKILL)
        elif phase=='rollback':self.fence('candidate');self.start('prior')
        else:raise ValueError('lab-unexpected-effect')
    def rollback_possible(self,p,history):
        return 'checkpoint-backup' in history and self.storage_identity()==self.storage and sha(self.schema)==p['schemaPolicySha256'] and self.holder('candidate',False) is not None
    def preserve_safe_state(self,p,history):
        if self.holder('candidate',False) is not None:self.fence('candidate')
    def coordinator(self):return Coordinator(self.journal,self,self.owner.public_key(),self.signer)
    def cleanup(self):
        for n in (*self.names.values(),self.db,'odisseu-lab-session-init-'+self.id):
            if self.owned('container',n,False):call('rm','-f',n,check=False)
        for kind,n in [('network',self.net),('volume',self.vol),('volume',self.session)]:
            if self.owned(kind,n,False):call(kind,'rm',n,check=False)
        for tag in self.tags.values():
            if self.owned('image',tag,False):call('image','rm',tag,check=False)
def exercise(mode):
    with tempfile.TemporaryDirectory(prefix='odisseu-image-lab-') as td:
        lab=Lab(td,fail=mode=='rollback',crash=mode=='crash')
        try:
            print('LAB_IMAGE_SWAP_BEGIN',mode,flush=True);lab.setup();prior_id=lab.holder('prior')['Id'];before=lab.storage
            print('LAB_EXACT_DISTINCT_IMAGES_OK',mode,flush=True)
            if mode=='crash':
                pid=os.fork()
                if pid==0:
                    try:lab.coordinator().run(lab.p,lab.ap)
                    finally:os._exit(5)
                _,status=os.waitpid(pid,0);require(os.WIFSIGNALED(status) and os.WTERMSIG(status)==signal.SIGKILL,'lab-actual-crash')
                candidate_id=lab.holder('candidate')['Id'];lab.crash=False
            r=lab.coordinator().run(lab.p,lab.ap)
            expected='rolled-back' if mode=='rollback' else 'ready';active='prior' if mode=='rollback' else 'candidate'
            require(r['outcome']==expected and lab.active(active) and lab.storage_identity()==before and lab.session_bytes(active)==lab.initial_session and lab.holder(active)['Id']!=prior_id and lab.rows()==['1:seed','2:candidate'],'lab-final-physical-proof')
            if mode=='crash':require(lab.holder('candidate')['Id']==candidate_id,'lab-crash-replayed-activation')
            require(lab.startup503['candidate']>=2 if mode!='rollback' else lab.startup503['prior']>=4,'lab-startup503-not-observed')
            print('REAL_IMAGE_SWAP_'+mode.upper()+'_PASS',flush=True)
        finally:lab.cleanup()
if __name__=='__main__':
    require(os.getenv('CI')=='true' and os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('ODISSEU_IMAGE_LAB_ONLY')=='1','lab-explicit-ci-only')
    try:
        for mode in ('success','rollback','crash'):exercise(mode)
    except Exception as exc:
        import traceback
        reason=str(exc) if isinstance(exc,ValueError) and re.fullmatch('[a-z][a-z0-9-]{1,100}',str(exc)) else ''
        print('LAB_IMAGE_SWAP_REFUSED',type(exc).__name__,reason,[(pathlib.Path(f.filename).name,f.lineno,f.name) for f in traceback.extract_tb(exc.__traceback__)][-8:],flush=True);raise SystemExit(2)
