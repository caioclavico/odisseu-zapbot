"""Hosted CI only: exact public Pro distribution with synthetic SQL and app images.
No production data, real WhatsApp, external runtime network, or live authorization.
"""
import os, pathlib, re, secrets, subprocess, tempfile, time, json, tarfile, hashlib, signal
from datomic_application_lab import Lab, call, inspect, D, HERE, LABEL
from actual_app_smoke import SOURCES, git
from contract import require

PG='postgres:17.12-bookworm@sha256:c971265bf9c7e0a53d124a8d1d08ec8ced4d51476eba8ae119301a925f8b83f5'
JAVA='eclipse-temurin:21.0.13.1_2-jdk-noble@sha256:06f327270060467879f070294ecf79e41423a181d275cebc5d8c8b9dcf3f2cde'
SECRET_NAMES=('pg_admin','datomic_password','peer_access','peer_secret','bridge_http_token','bridge_maintenance_token')
class ProLab(Lab):
    def __init__(self,root):
        super().__init__(root)
        self.storage='pro-lab-storage-'+self.id;self.clients='pro-lab-clients-'+self.id
        self.pg='pro-lab-postgres-'+self.id;self.tx='pro-lab-transactor-'+self.id;self.peer='pro-lab-peer-'+self.id
        self.pgvol='pro-lab-pg-volume-'+self.id;self.secret_dir=self.root/'secrets';self.secret_dir.mkdir(mode=0o700)
        self.state='pro-lab-bridge-state-'+self.id;self.jobs=[]
        self.tags['jvm']='odisseu-pro-offline:'+self.id
        self.started=False
    def secrets(self):
        values={n:secrets.token_hex(32) for n in SECRET_NAMES}
        values.update(bridge_http_token=self.token,bridge_maintenance_token=self.maint)
        for n,v in values.items():
            p=self.secret_dir/n;p.write_text(v+'\n');p.chmod(0o444)
        def openssl(*args):
            subprocess.run(['openssl',*args],cwd=self.secret_dir,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=30)
        openssl('req','-x509','-newkey','rsa:3072','-nodes','-keyout','ca.key','-out','pg_ca','-days','1','-subj','/CN=Pro lab synthetic CA','-addext','basicConstraints=critical,CA:TRUE')
        openssl('req','-newkey','rsa:3072','-nodes','-keyout','pg_key','-out','pg.csr','-subj','/CN=postgres')
        (self.secret_dir/'pg.ext').write_text('subjectAltName=DNS:postgres\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n')
        openssl('x509','-req','-in','pg.csr','-CA','pg_ca','-CAkey','ca.key','-CAcreateserial','-out','pg_cert','-days','1','-extfile','pg.ext')
        openssl('verify','-CAfile','pg_ca','-verify_hostname','postgres','pg_cert')
        for n in ('pg_key','pg_ca','pg_cert'):(self.secret_dir/n).chmod(0o444)
    def mounts(self,*names):
        return [a for n in names for a in ('--mount','type=bind,source='+str(self.secret_dir/n)+',target=/run/secrets/'+n+',readonly')]
    def build_pro(self):
        source,tree,version=SOURCES[0]
        require(git('rev-parse',source+'^{tree}').decode().strip()==tree,'pro-lab-source')
        self.context=self.root/'pro-context';self.context.mkdir()
        archive=self.root/'public-pro-context.tar'
        with archive.open('xb') as f:subprocess.run(['git','archive','--format=tar',source,'deploy/contabo-datomic-pro','src/clj','migrations','deps.edn'],stdout=f,check=True,timeout=90)
        with tarfile.open(archive) as z:z.extractall(self.context,filter='data')
        pro=self.context/'deploy/contabo-datomic-pro'
        original=(pro/'prepare-build.sh').read_text()
        require('60ac6bc5f04fefb85a5aeef6a5e6c5369c5a880ca6b9f205e00a12719e7bd2dc' in original,'pro-lab-original-archive-pin')
        log=self.root/'pro-build.log'
        with log.open('xb') as f:
            subprocess.run(['sh','prepare-build.sh'],cwd=pro,stdout=f,stderr=subprocess.STDOUT,check=True,timeout=400)
        z=pro/'.build/datomic-pro-1.0.7745.zip'
        h=hashlib.file_digest(z.open('rb'),'sha256').hexdigest()
        require(h=='60ac6bc5f04fefb85a5aeef6a5e6c5369c5a880ca6b9f205e00a12719e7bd2dc','pro-lab-distribution')
        print('PRO_LAB_OFFICIAL_DISTRIBUTION_PASS',h,flush=True)
        # Only lab sources from exact Git + separate fixture; original transactor
        # entrypoint preserved. No runtime image download/private Maven auth.
        for name in ('src','migrations','deps.edn'):
            os.rename(self.context/name,pro/name)
        (pro/'fixture.clj').write_bytes((HERE/'datomic_pro_bridge_lab.clj').read_bytes())
        launcher='#!/bin/sh\nset -eu\ncd /opt/datomic\ncp="$(bin/classpath | tr \047:\047 \047\\n\047 | while IFS= read -r p; do case "$p" in /*) printf "%s:" "$p";; *) printf "/opt/datomic/%s:" "$p";; esac; done)/app/src/clj:/app/src/clj/resources:/app"\ncd /app\nexec java -Xms128m -Xmx1024m --enable-native-access=ALL-UNNAMED -cp "$cp" clojure.main /app/fixture.clj "$@"\n'
        (pro/'fixture.sh').write_text(launcher)
        extra='\nUSER root\nRUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*\nCOPY src/clj /app/src/clj\nCOPY migrations /app/migrations\nCOPY deps.edn fixture.clj fixture.sh /app/\nRUN chmod 0555 /app/fixture.sh\nUSER 10001:10001\n'
        (pro/'Dockerfile.lab').write_text((pro/'Dockerfile').read_text()+extra)
        (pro/'Dockerfile.lab.dockerignore').write_text((pro/'.dockerignore').read_text()+'\n!src/\n!src/clj/\n!src/clj/**\n!migrations/\n!migrations/**\n!deps.edn\n!fixture.clj\n!fixture.sh\n!Dockerfile.lab\n')
        with log.open('ab') as f:
            subprocess.run(D+['build','--pull','--label',self.label,'--label','odisseu.public-source='+source,'--build-arg','JAVA_IMAGE='+JAVA,'-f',str(pro/'Dockerfile.lab'),'-t',self.tags['jvm'],str(pro)],stdout=f,stderr=subprocess.STDOUT,check=True,timeout=1200)
        self.images['jvm']=self.owned('image',self.tags['jvm'])['Id']
        print('PRO_LAB_PUBLIC_IMAGE_BUILT',self.images['jvm'],flush=True)
        self.pro=pro
    def isolated_net(self,n):
        x=self.owned('network',n);require(x['Internal'] is True and x['Driver']=='bridge','pro-lab-network')
        return x
    def run_pro(self,name,net,entry,*args,mounts=(),secrets=(),detach=False,aliases=()):
        self.isolated_net(net)
        a=['run','--pull','never','--name',name,'--label',self.label,'--network',net,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--tmpfs','/tmp:rw,nosuid,size=512m','-e','ODISSEU_DATOMIC_PRO_LAB_ONLY=1']
        if detach:a+=['-d']
        for alias in aliases:a+=['--network-alias',alias]
        a+=self.mounts(*secrets)
        for m in mounts:a+=['--mount',m]
        a+=['--entrypoint',entry,self.images['jvm'],*args]
        self.jobs.append(name);r=call(*a,check=False,timeout=360)
        if r.returncode:
            markers=re.findall(rb'^PRO_LAB_CLJ_REFUSED [A-Za-z0-9_]+$',r.stdout,re.M)
            print('PRO_LAB_JOB_REFUSED',name.split('-'+self.id)[0],r.returncode,[v.decode() for v in markers],flush=True)
        require(r.returncode==0,'pro-lab-job-refused');return r
    def setup(self):
        self.build('prior',*SOURCES[0]);self.build('candidate',*SOURCES[1]);self.build_pro();self.setup_runtime()
    def setup_runtime(self):
        self.secrets()
        for n in (self.storage,self.clients):call('network','create','--internal','--label',self.label,n)
        for n in (self.pgvol,self.node_data,self.state):call('volume','create','--label',self.label,n)
        call('pull',PG,timeout=300)
        for v,img,uid in ((self.node_data,self.images['prior'],1000),(self.state,self.images['jvm'],10001)):
            self.owned('volume',v)
            call('run','--rm','--pull','never','--label',self.label,'--network','none','--read-only','--cap-drop','ALL','--cap-add','CHOWN','--cap-add','FOWNER','--security-opt','no-new-privileges','--user','0:0','--mount','type=volume,source='+v+',target=/fixture-data,volume-nocopy','--entrypoint','sh',img,'-c',f'chown {uid}:{uid} /fixture-data && chmod 700 /fixture-data')
        call('run','-d','--pull','never','--name',self.pg,'--label',self.label,'--network',self.storage,'--network-alias','postgres','--security-opt','no-new-privileges','--shm-size','256m','-e','POSTGRES_USER=postgres','-e','POSTGRES_DB=odisseu_staging','-e','POSTGRES_PASSWORD_FILE=/run/secrets/pg_admin','-e','POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256','--mount','type=volume,source='+self.pgvol+',target=/var/lib/postgresql/data,volume-nocopy','--mount','type=bind,source='+str(self.pro/'postgres/01-init.sh')+',target=/docker-entrypoint-initdb.d/01-init.sh,readonly',*self.mounts('pg_admin','datomic_password','pg_cert','pg_key'),PG)
        limit=time.monotonic()+120
        while time.monotonic()<limit:
            r=call('exec','-u','postgres',self.pg,'psql','-XAt','-U','postgres','-d','odisseu_staging','-c',"SELECT (NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication) AND current_setting('ssl')='on' AND has_database_privilege(rolname,'odisseu_staging','CONNECT') AND has_table_privilege(rolname,'public.datomic_kvs','SELECT') AND has_table_privilege(rolname,'public.datomic_kvs','INSERT') AND has_table_privilege(rolname,'public.datomic_kvs','UPDATE') AND has_table_privilege(rolname,'public.datomic_kvs','DELETE') FROM pg_roles WHERE rolname='datomic_staging'",check=False)
            if r.returncode==0 and r.stdout.strip()==b't' and call('exec',self.pg,'pg_isready','-h','127.0.0.1','-U','postgres','-d','odisseu_staging',check=False).returncode==0:break
            time.sleep(2)
        else:raise ValueError('pro-lab-pg-tls-role')
        print('PRO_LAB_POSTGRES_TLS_RESTRICTED_ROLE_PASS',flush=True)
        self.run_pro(self.tx,self.storage,'/opt/staging/start.sh','transactor',secrets=('datomic_password','pg_ca'),detach=True,aliases=('transactor',))
        limit=time.monotonic()+150
        while time.monotonic()<limit:
            if call('exec',self.tx,'bash','-c','</dev/tcp/transactor/4334',check=False,timeout=5).returncode==0:break
            require(self.owned('container',self.tx)['State']['Running'],'pro-lab-transactor-exit');time.sleep(2)
        else:raise ValueError('pro-lab-transactor-timeout')
        r=self.run_pro('pro-lab-bootstrap-'+self.id,self.storage,'/app/fixture.sh','bootstrap',secrets=('datomic_password','pg_ca'))
        require(b'PRO_LAB_TWO_DATABASES_CREATED' in r.stdout,'pro-lab-bootstrap')
        self.run_pro(self.peer,self.storage,'/app/fixture.sh','peer',secrets=('datomic_password','pg_ca','peer_access','peer_secret'),detach=True)
        call('network','connect','--alias','bridge-peer',self.clients,self.peer)
        limit=time.monotonic()+120
        while time.monotonic()<limit:
            if call('exec',self.peer,'bash','-c','</dev/tcp/127.0.0.1/8998',check=False,timeout=5).returncode==0:break
            require(self.owned('container',self.peer)['State']['Running'],'pro-lab-peer-exit');time.sleep(2)
        else:raise ValueError('pro-lab-peer-timeout')
        self.start_bridge()
    def bridge_state(self):
        x=self.owned('container',self.bridge)
        require(x['Image']==self.images['jvm'] and set(x['NetworkSettings']['Networks'])=={self.clients} and not x['HostConfig']['PortBindings'] and x['HostConfig']['ReadonlyRootfs'] and x['HostConfig']['CapDrop']==['ALL'],'pro-lab-bridge-isolation')
        self.isolated_net(self.clients);storage=self.isolated_net(self.storage)
        require(set(storage['Containers'])=={self.owned('container',n)['Id'] for n in (self.pg,self.tx,self.peer)},'pro-lab-storage-inventory')
        require(set(self.isolated_net(self.clients)['Containers'])=={x['Id'],self.owned('container',self.peer)['Id']},'pro-lab-client-inventory')
        require(any(m.get('Name')==self.state and m['Destination']=='/state' for m in x['Mounts']),'pro-lab-state')
        return x
    def start_bridge(self):
        require(self.owned('container',self.node,False) is None and self.owned('container',self.bridge,False) is None and not self.volume_users(self.state),'pro-lab-single-writer-process')
        self.run_pro(self.bridge,self.clients,'/app/fixture.sh','bridge','restart' if self.started else 'initial',mounts=('type=volume,source='+self.state+',target=/state,volume-nocopy',),secrets=('peer_access','peer_secret','bridge_http_token','bridge_maintenance_token'),detach=True)
        self.started=True
        # Existing maintenance() expands this lab token only inside bridge;
        # override to read the mounted file, no environment secret in output.
        h=self.wait_bridge();print('PRO_LAB_ACTUAL_BRIDGE_READY',h['maintenance']['phase'],flush=True)
    def maintenance(self,action):
        require(action in ('status','enter?timeoutMs=10000','freeze','thaw','resume'),'pro-lab-action')
        method='GET' if action=='status' else 'POST'
        cmd='exec curl -fsS -m 60 -X "$1" -H "X-A6-Maintenance-Token: $(cat /run/secrets/bridge_maintenance_token)" "http://127.0.0.1:18090/ops/maintenance/$2"'
        r=call('exec',self.bridge,'sh','-c',cmd,'fixture',method,action,timeout=75)
        v=json.loads(r.stdout);require(v['ok'] is True,'pro-lab-maintenance');return v['data']
    def stop_bridge(self):
        self.phase('frozen');require(self.owned('container',self.node,False) is None,'pro-lab-node-absent')
        call('stop','-t','30',self.bridge,timeout=45);x=self.owned('container',self.bridge)
        require(not x['State']['Running'] and not x['State']['OOMKilled'] and x['State']['ExitCode'] in (0,143),'pro-lab-bridge-stop')
        call('rm',self.bridge);require(not self.volume_users(self.state),'pro-lab-state-released')
    def snapshot(self,mode,allow_frozen=False):
        if allow_frozen:
            require(self.current is not None,'pro-lab-frozen-backup-node');self.node_phase('quiescent');self.phase('frozen')
        else:require(self.owned('container',self.bridge,False) is None and self.owned('container',self.node,False) is None,'pro-lab-backup-frozen-absent')
        # Native Pro backup, verification and read of immutable backup DB values.
        v='pro-lab-backup-'+mode+'-'+self.id;self.clones[mode]=v;call('volume','create','--label',self.label,v)
        call('run','--rm','--pull','never','--label',self.label,'--network','none','--read-only','--cap-drop','ALL','--cap-add','CHOWN','--cap-add','FOWNER','--security-opt','no-new-privileges','--user','0:0','--mount','type=volume,source='+v+',target=/fixture-data,volume-nocopy','--entrypoint','sh',self.images['jvm'],'-c','chown 10001:10001 /fixture-data && chmod 700 /fixture-data')
        mount=('type=volume,source='+v+',target=/backup,volume-nocopy',); sec=('datomic_password','pg_ca')
        def job(kind,*args):return self.run_pro('pro-lab-backup-'+mode+'-'+kind+'-'+self.id,self.storage,'/app/fixture.sh',*args,mounts=tuple(m+',readonly' for m in mount) if kind.startswith('verify-') or kind=='read' else mount,secrets=sec)
        job('observe','observe',mode)
        for role in ('core','platform'):
            job('write-'+role,'backup-one',role);job('verify-'+role,'verify-one',role)
        r=job('read','read-backup',mode)
        m=re.findall(rb'^PRO_LAB_NATIVE_BACKUP_READ_PASS (cutover|final) ([0-9]+) ([0-9]+) ([a-f0-9]{64}) ([a-f0-9]{64})$',r.stdout,re.M)
        require(len(m)==1 and m[0][0].decode()==mode,'pro-lab-native-backup-proof');print(r.stdout.decode().splitlines()[-1],flush=True)
        return int(m[0][1]),int(m[0][2]),m[0][3].decode(),m[0][4].decode()
    def persist_operation(self,op,state,extra):
        # Per-attempt append-only fsynced fixture journal, no history rewriting.
        folder=self.root/("operation-"+op);folder.mkdir(mode=0o700,exist_ok=True)
        target=folder/state
        data=json.dumps({"operation":op,"state":state,**extra},sort_keys=True).encode()+b"\n"
        with target.open('xb') as f:f.write(data);f.flush();os.fsync(f.fileno())
        fd=os.open(folder,os.O_DIRECTORY|os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)
    def fault_candidate(self,kind):
        require(kind in ('normal','startup-exit','never-ready','executor-kill'),'pro-lab-fault-kind')
        self.phase('frozen')
        require(self.owned('container',self.node,False) is None and not self.volume_users(self.node_data),'pro-lab-fault-exclusive')
        b=self.bridge_state();guard=HERE/'no_whatsapp_guard.cjs'
        # Exact normal application image; early exit is explicit entrypoint
        # injection, never-ready is regular app with an unreachable loopback
        # bridge port. No real session/WA and bridge remains frozen.
        args=['run','-d','--pull','never','--name',self.node,'--label',self.label,'--network','container:'+b['Id'],'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--tmpfs','/tmp:rw,noexec,nosuid,size=64m,uid=1000,gid=1000','--mount','type=volume,source='+self.node_data+',target=/app/data,volume-nocopy','--mount','type=bind,source='+str(guard)+',target=/fixture/no-whatsapp.cjs,readonly','-e','WHATSAPP_TRANSPORT=disabled','-e','APP_ENV=staging','-e','POKEMON_RAID_AUTO_TICK=false','-e','POKEMON_ADAPTER=jvm','-e','POKEMON_JVM_URL=http://127.0.0.1:'+('18090' if kind=='normal' else '18091'),'-e','POKEMON_JVM_TOKEN='+self.token,'-e','ODISSEU_DATOMIC_LAB_ONLY=1','-e','ODISSEU_NODE_MAINTENANCE_FILE=/app/data/lab-maintenance.json','-e','ODISSEU_NODE_MAINTENANCE_TOKEN='+self.node_maint,'-e','NODE_OPTIONS=--require=/fixture/no-whatsapp.cjs']
        if kind=='startup-exit':args+=['--entrypoint','sh']
        args+=[self.images['candidate']]
        if kind=='startup-exit':args+=['-c','exit 42']
        call(*args);self.current='candidate';return self.node_state('candidate')['Id']
    def fail_and_rollback(self,kind):
        # The last prior image is healthy. Durable intent precedes any
        # container operation; only frozen fixture authority permits rollback.
        started=time.monotonic();self.freeze();self.stop_node()
        op=secrets.token_hex(8);self.persist_operation(op,'intent',{"kind":kind,"candidateImage":self.images['candidate'],"priorImage":self.images['prior']})
        if kind=='executor-kill':
            pid=os.fork()
            if pid==0:
                try:
                    cid=self.fault_candidate(kind);self.persist_operation(op,'candidate-created',{"container":cid})
                    os.kill(os.getpid(),signal.SIGKILL)
                except BaseException:os._exit(3)
            _,status=os.waitpid(pid,0)
            require(os.WIFSIGNALED(status) and os.WTERMSIG(status)==signal.SIGKILL,'pro-lab-executor-kill')
            folder=self.root/("operation-"+op)
            record=json.loads((folder/'candidate-created').read_text())
            require(record['operation']==op and record['state']=='candidate-created','pro-lab-reconcile-journal')
            self.current='candidate';cid=self.node_state('candidate')['Id']
            require(cid==record['container'],'pro-lab-reconcile-exact-container')
            print('PRO_LAB_EXECUTOR_KILL_RECONCILED',cid,flush=True)
        else:
            cid=self.fault_candidate(kind);self.persist_operation(op,'candidate-created',{"container":cid})
        if kind=='startup-exit':
            st=call('wait',self.node,timeout=20).stdout.strip();require(st==b'42','pro-lab-startup-exit-injected')
        else:
            deadline=time.monotonic()+15;observations=0
            probe="const h=require('node:http');const q=h.get('http://127.0.0.1:3001/jvm-health',r=>{r.resume();console.log(r.statusCode);});q.on('error',()=>process.exit(4));"
            while time.monotonic()<deadline:
                r=call('exec',self.node,'node','-e',probe,check=False,timeout=4)
                if r.returncode==0:
                    code=r.stdout.decode().splitlines()[-1]
                    require(code=='503','pro-lab-fault-unexpected-ready');observations+=1
                time.sleep(.5)
            require(observations>0,'pro-lab-never-ready-observed')
        self.phase('frozen');x=self.node_state('candidate');require(x['Id']==cid,'pro-lab-failed-candidate-exact')
        self.persist_operation(op,'rollback-intent',{"container":cid})
        # Exact failed synthetic holder only, no physical alternative writer;
        # do not use force removal or delete volume/image.
        if x['State']['Running']:
            call('kill','--signal','KILL',self.node,timeout=10)
            require(not self.node_state('candidate')['State']['Running'],'pro-lab-fault-stopped')
        call('rm',self.node);self.current=None
        require(self.owned('container',self.node,False) is None and not self.volume_users(self.node_data),'pro-lab-fault-exclusive-rollback')
        prior=self.start_node('prior',deadline_seconds=60);require(prior!=cid,'pro-lab-prior-rollback-identity')
        self.client('frozen');self.resume();self.client('rollback')
        self.persist_operation(op,'rolled-back',{"priorContainer":prior})
        duration=round(time.monotonic()-started,3)
        require(duration<120,'pro-lab-bounded-rollback')
        print('PRO_LAB_AUTOMATIC_ROLLBACK_PASS',kind,duration,flush=True)
    def cleanup(self):
        # Each identifier is randomized by this invocation and label-verified.
        for n in dict.fromkeys([self.node,self.bridge,self.peer,self.tx,self.pg,*reversed(self.jobs)]):
            if self.owned('container',n,False):call('rm','-f',n,check=False)
        for n in (self.storage,self.clients):
            if self.owned('network',n,False):call('network','rm',n,check=False)
        for n in (self.pgvol,self.node_data,self.state,*self.clones.values()):
            if self.owned('volume',n,False):call('volume','rm',n,check=False)
        for t in self.tags.values():
            if self.owned('image',t,False):call('image','rm',t,check=False)

def main():
    require(os.getenv('CI')=='true' and os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('RUNNER_ENVIRONMENT')=='github-hosted' and os.getenv('ODISSEU_DATOMIC_PRO_LAB_ONLY')=='1' and os.getenv('GITHUB_REF')=='refs/heads/test/odisseu-datomic-pro-image-lab-v1','pro-lab-ci-only')
    with tempfile.TemporaryDirectory(prefix='odisseu-pro-lab-') as td:
        l=ProLab(td)
        try:
            l.setup();l.phase('open');old=l.start_node('prior');l.node_phase('open');l.client('initial')
            start=time.monotonic();l.freeze();l.client('frozen');l.stop_node();l.stop_bridge()
            before=l.snapshot('cutover');l.start_bridge();l.refreeze_after_restart()
            candidate=l.start_node('candidate');l.node_phase('quiescent');require(candidate!=old,'pro-lab-image-swap')
            l.client('frozen');l.resume();l.client('candidate')
            print('PRO_LAB_SUCCESS_RECOVERY_SECONDS',round(time.monotonic()-start,3),flush=True)
            start=time.monotonic();l.freeze();l.client('frozen');l.stop_node()
            prior=l.start_node('prior');require(prior not in (old,candidate),'pro-lab-rollback-id')
            l.client('frozen');l.resume();l.client('rollback')
            print('PRO_LAB_ROLLBACK_SECONDS',round(time.monotonic()-start,3),flush=True)
            for fault in ('startup-exit','never-ready','executor-kill'):
                def overtime(_s,_f):raise TimeoutError('pro-lab-rollback-deadline')
                old_handler=signal.signal(signal.SIGALRM,overtime);signal.alarm(120)
                try:l.fail_and_rollback(fault)
                finally:signal.alarm(0);signal.signal(signal.SIGALRM,old_handler)
            l.freeze();l.stop_node();l.stop_bridge();after=l.snapshot('final')
            require(after[0]>before[0] and after[1]>before[1] and after[2]!=before[2] and after[3]==before[3],'pro-lab-native-continuity')
            print('PRO_LAB_ACTUAL_IMAGE_SWITCH_BACKUP_ROLLBACK_PASS',flush=True)
        finally:l.cleanup()
if __name__=='__main__':
    try:main()
    except Exception as e:
        import traceback
        reason=str(e) if isinstance(e,ValueError) and re.fullmatch('[a-z][a-z0-9-]{1,100}',str(e)) else ''
        print('PRO_LAB_REFUSED',type(e).__name__,reason,[(pathlib.Path(f.filename).name,f.lineno,f.name) for f in traceback.extract_tb(e.__traceback__)][-8:],flush=True);raise SystemExit(2)
