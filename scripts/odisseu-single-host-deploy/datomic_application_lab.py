"""Actual public app images + actual disposable Datomic LOCAL bridge.
Dedicated CI only, no Pro distribution/production credentials/WA.
"""
import json,os,pathlib,re,secrets,subprocess,tarfile,tempfile,time
from contract import require,sha
from actual_app_smoke import SOURCES,git
D=['docker','--host','unix:///var/run/docker.sock']
LABEL='odisseu.datomic-offline-lab'
HERE=pathlib.Path(__file__).resolve().parent
def call(*a,check=True,input=None,timeout=60):
    return subprocess.run(D+list(a),input=input,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,check=check)
def inspect(kind,n,required=True):
    r=call(kind,'inspect',n,check=False)
    if r.returncode:
        require(not required,'datomic-lab-inspect-absent');return None
    v=json.loads(r.stdout);require(len(v)==1,'datomic-lab-inspect-inventory');return v[0]
class Lab:
    def __init__(self,root):
        self.root=pathlib.Path(root);self.id=secrets.token_hex(8);self.label=LABEL+'='+self.id
        self.system='single-host-datomic-lab-'+self.id;self.bridge='odisseu-datomic-lab-bridge-'+self.id
        self.node='odisseu-datomic-lab-node-'+self.id
        self.volume='odisseu-datomic-lab-original-'+self.id
        self.clones={m:'odisseu-datomic-lab-'+m+'-'+self.id for m in ('cutover','final')}
        self.tags={r:'odisseu-datomic-offline:'+self.id+'-'+r for r in ('prior','candidate','jvm')}
        self.token=secrets.token_hex(32);self.maint=secrets.token_hex(32)
        self.images={};self.current=None
    def owned(self,kind,n,required=True):
        x=inspect(kind,n,required)
        if x is None:return None
        labels=x.get('Labels') or x.get('Config',{}).get('Labels') or {}
        require(labels.get(LABEL)==self.id,'datomic-lab-resource-label');return x
    def build(self,role,source,tree,version):
        require(git('rev-parse',source+'^{tree}').decode().strip()==tree and json.loads(git('show',source+':package.json'))['version']==version,'datomic-lab-public-source')
        context=self.root/(role+'-context');context.mkdir();archive=self.root/(role+'.tar')
        with archive.open('xb') as f:subprocess.run(['git','archive','--format=tar',source],stdout=f,check=True,timeout=90)
        with tarfile.open(archive) as z:z.extractall(context,filter='data')
        dockerfile='Dockerfile'
        if role=='jvm':
            # Actual public Dockerfile.jvm, lab pins the single CLI URL to
            # the same already-reviewed public CI version. No Pro distribution.
            orig=(context/'Dockerfile.jvm').read_text();a='releases/latest/download/linux-install.sh';b='releases/download/1.12.6.1673/linux-install.sh'
            require(orig.count(a)==1,'datomic-lab-cli-pin-source')
            dockerfile='Dockerfile.lab-jvm'
            # Clojure CLI needs a writable .cpcache even with dependencies
            # prefetched. The bridge-only diagnostic identified this exact
            # startup category. Resolve the public classpath during build,
            # not at runtime; retain the original storage entrypoint and
            # bridge namespace, no capability/network/read-only relaxation.
            launcher='#!/bin/sh\nset -eu\ncp="$(cat /app/lab-classpath)"\ntest -n "$cp"\nexec java -Xms64m -Xmx1024m -XX:+UseG1GC -cp "$cp" clojure.main "$@"\n'
            (context/'lab-java.sh').write_text(launcher)
            extra='\nRUN clojure -Spath > /app/lab-classpath && test -s /app/lab-classpath && test "$(wc -l < /app/lab-classpath)" -eq 1 && chmod 0444 /app/lab-classpath\nCOPY lab-java.sh /app/lab-java.sh\nRUN chmod 0555 /app/lab-java.sh\n'
            (context/dockerfile).write_text(orig.replace(a,b)+extra)
        log=self.root/(role+'-build.log')
        with log.open('xb') as f:
            r=subprocess.run(D+['build','--pull','--label',self.label,'--label','odisseu.public-source='+source,'-f',str(context/dockerfile),'-t',self.tags[role],str(context)],stdout=f,stderr=subprocess.STDOUT,timeout=1500)
        if r.returncode:
            raw=log.read_bytes()[-262144:].lower();print('DATOMIC_LAB_PUBLIC_BUILD_REFUSED',role,{'network':b'network' in raw or b'timeout' in raw,'notFound':b'not found' in raw,'maven':b'maven' in raw,'npm':b'npm' in raw},flush=True);raise ValueError('datomic-lab-public-build')
        x=self.owned('image',self.tags[role]);require(x['Config']['Labels']['odisseu.public-source']==source,'datomic-lab-image-source')
        self.images[role]=x['Id'];print('DATOMIC_LAB_PUBLIC_IMAGE_BUILT',role,version,source,x['Id'],flush=True)
        # Remove source archive from scratch; fixture image stays immutable.
        archive.unlink()
    def setup(self):
        self.build('prior',*SOURCES[0]);self.build('candidate',*SOURCES[1]);self.build('jvm',*SOURCES[0])
        require(len(set(self.images.values()))==3,'datomic-lab-distinct-images')
        for n in (self.volume,*self.clones.values()):call('volume','create','--label',self.label,n)
        self.start_bridge()
    def bridge_state(self):
        x=self.owned('container',self.bridge);require(x['Image']==self.images['jvm'] and x['HostConfig']['NetworkMode']=='none' and not x['HostConfig']['PortBindings'] and not x['HostConfig']['Privileged'] and x['HostConfig']['ReadonlyRootfs'],'datomic-lab-exact-bridge')
        require(any(m.get('Name')==self.volume and m['Destination']=='/data/datomic-local' for m in x['Mounts']) and all(m.get('Name')==self.volume or m['Type']=='tmpfs' for m in x['Mounts']),'datomic-lab-bridge-volume')
        return x
    def volume_users(self,volume):
        return call('ps','-aq','--filter','volume='+volume).stdout.decode().split()
    def health_bridge(self):
        r=call('exec',self.bridge,'curl','-fsS','-m','4','http://127.0.0.1:18090/health',check=False)
        if r.returncode:return None
        j=json.loads(r.stdout);d=j.get('data') or {};require(j.get('ok') is True and d.get('status')=='up' and d.get('platformEnabled') is True,'datomic-lab-bridge-health')
        return d
    def bridge_diagnostic(self):
        x=self.bridge_state();st=x['State']
        result=subprocess.run(D+['logs','--tail','150',self.bridge],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,check=False)
        raw=(result.stdout+result.stderr)[-65536:];low=raw.lower()
        categories={k:v in low for k,v in {'readonly':b'read-only file system','permission':b'permission denied','no-class':b'could not locate','dependency':b'failed to read artifact descriptor','network':b'network is unreachable','missing-file':b'no such file','cache':b'cpcache','maven':b'maven','mount':b'mountinfo','capability':b'cap_sys_admin','oom':b'outofmemory','schema':b'schema','storage':b'storage','writer-lock':b'writer_lock_held','maintenance':b'maintenance_','reader':b'syntax error','address':b'address already in use'}.items()}
        fixed=[x.decode() for x in re.findall(rb'\b(?:bridge_storage_forbidden|writer_lock_held|maintenance_marker_must_share_datomic_storage|maintenance_mutating_bootstrap_forbidden|maintenance_database_missing|private_bind_required|bridge_token_required)\b',raw)]
        frames=[]
        for line in raw.splitlines():
            m=re.search(rb'(?:Execution error|Syntax error)(?: \(([A-Za-z0-9_.]+)\))? at ([A-Za-z0-9_.!?/-]{1,160}) \(([A-Za-z0-9_.-]{1,100}):(\d{1,8})\)',line)
            if m:frames.append([v.decode() if v else None for v in m.groups()])
        print('DATOMIC_LAB_BRIDGE_DIAGNOSTIC',json.dumps({'exitCode':st['ExitCode'],'oomKilled':st['OOMKilled'],'categories':categories,'fixedReasons':sorted(set(fixed)),'frames':frames[-8:],'logBytesObserved':len(raw)},sort_keys=True),flush=True)
    def wait_bridge(self):
        deadline=time.monotonic()+150
        while time.monotonic()<deadline:
            h=self.health_bridge()
            if h:return h
            if not self.bridge_state()['State']['Running']:
                self.bridge_diagnostic();raise ValueError('datomic-lab-bridge-exited')
            time.sleep(1)
        self.bridge_diagnostic();raise ValueError('datomic-lab-bridge-timeout')
    def start_bridge(self):
        require(self.owned('container',self.node,False) is None and self.owned('container',self.bridge,False) is None and not self.volume_users(self.volume),'datomic-lab-no-concurrent-volume-holder')
        self.owned('volume',self.volume)
        env={'APP_ENV':'staging','ODISSEU_BRIDGE_HOST':'127.0.0.1','ODISSEU_BRIDGE_PORT':'18090','ODISSEU_BRIDGE_ALLOW_PRIVATE_BIND':'false','ODISSEU_BRIDGE_SYSTEM':self.system,'ODISSEU_BRIDGE_STORAGE':'/data/datomic-local','ODISSEU_BRIDGE_DB':'lab-pokemon','ODISSEU_PLATFORM_DB':'lab-platform','ODISSEU_PLATFORM_ENABLED':'true','ODISSEU_BRIDGE_SEED':'false','ODISSEU_BRIDGE_RESET':'false','ODISSEU_BRIDGE_ALLOW_TEST_RNG':'false','ODISSEU_BRIDGE_RAID_AUTO_TICK':'false','ODISSEU_DASHBOARD_ENABLED':'false','ODISSEU_BRIDGE_TOKEN':self.token,'ODISSEU_BRIDGE_MAINTENANCE_TOKEN':self.maint}
        args=[v for k,x in env.items() for v in ('-e',k+'='+x)]
        call('run','-d','--pull','never','--name',self.bridge,'--label',self.label,'--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--tmpfs','/tmp:rw,nosuid,size=128m','--tmpfs','/app/.cpcache:rw,nosuid,size=16m','--mount','type=volume,source='+self.volume+',target=/data/datomic-local',*args,self.images['jvm'],'/usr/local/bin/jvm-storage-entrypoint.sh','/app/lab-java.sh','-m','odisseu.bridge.http-server')
        x=self.bridge_state();require(len(self.volume_users(self.volume))==1,'datomic-lab-single-storage-holder');h=self.wait_bridge();print('DATOMIC_ACTUAL_BRIDGE_LOCAL_READY',x['Id'],h['maintenance']['phase'],flush=True)
    def maintenance(self,action):
        require(action in ('status','enter?timeoutMs=10000','freeze','resume'),'datomic-lab-maintenance-action')
        method='GET' if action=='status' else 'POST'
        # Secret expansion stays inside the isolated bridge; no values printed.
        cmd='exec curl -fsS -m 60 -X "$1" -H "X-A6-Maintenance-Token: $ODISSEU_BRIDGE_MAINTENANCE_TOKEN" "http://127.0.0.1:18090/ops/maintenance/$2"'
        r=call('exec',self.bridge,'sh','-c',cmd,'fixture',method,action,timeout=75)
        v=json.loads(r.stdout);require(v['ok'] is True,'datomic-lab-maintenance-refused');return v['data']
    def phase(self,expected):
        q=self.maintenance('status');require(q['phase']==expected and q.get('activeWrites',q.get('active-writes'))==0,'datomic-lab-gate-phase');return q
    def freeze(self):
        self.maintenance('enter?timeoutMs=10000');self.maintenance('freeze');self.phase('frozen')
    def resume(self):
        self.phase('frozen');self.maintenance('resume');self.phase('open')
    def node_state(self,r):
        x=self.owned('container',self.node);b=self.bridge_state();mode=x['HostConfig']['NetworkMode']
        require(x['Image']==self.images[r] and mode.startswith('container:') and inspect('container',mode.split(':',1)[1])['Id']==b['Id'] and x['HostConfig']['PidMode'] in ('','private') and not x['HostConfig']['PortBindings'] and x['HostConfig']['ReadonlyRootfs'] and not x['HostConfig']['Privileged'],'datomic-lab-node-isolation')
        require(all((m['Type']=='bind' and m['Destination']=='/fixture/no-whatsapp.cjs' and not m['RW']) or (m['Type']=='tmpfs' and m['Destination'] in ('/tmp','/app/data')) for m in x['Mounts']),'datomic-lab-no-session-or-database-mount')
        require('WHATSAPP_TRANSPORT=disabled' in x['Config']['Env'] and 'ODISSEU_DATOMIC_LAB_ONLY=1' in x['Config']['Env'],'datomic-lab-wa-disabled')
        return x
    def start_node(self,r):
        require(self.owned('container',self.node,False) is None and self.bridge_state()['State']['Running'],'datomic-lab-prior-node-absent')
        b=self.bridge_state();guard=HERE/'no_whatsapp_guard.cjs'
        call('run','-d','--pull','never','--name',self.node,'--label',self.label,'--network','container:'+b['Id'],'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--tmpfs','/tmp:rw,noexec,nosuid,size=64m,uid=1000,gid=1000','--tmpfs','/app/data:rw,noexec,nosuid,size=16m,uid=1000,gid=1000','--mount','type=bind,source='+str(guard)+',target=/fixture/no-whatsapp.cjs,readonly','-e','WHATSAPP_TRANSPORT=disabled','-e','APP_ENV=staging','-e','POKEMON_RAID_AUTO_TICK=false','-e','POKEMON_ADAPTER=jvm','-e','POKEMON_JVM_URL=http://127.0.0.1:18090','-e','POKEMON_JVM_TOKEN='+self.token,'-e','ODISSEU_DATOMIC_LAB_ONLY=1','-e','NODE_OPTIONS=--require=/fixture/no-whatsapp.cjs',self.images[r])
        self.current=r;x=self.node_state(r)
        probe="const h=require('node:http');const q=h.get('http://127.0.0.1:3001/jvm-health',r=>{let s='';r.on('data',x=>s+=x);r.on('end',()=>console.log(JSON.stringify([r.statusCode,JSON.parse(s)])));});q.on('error',()=>process.exit(4));"
        deadline=time.monotonic()+180
        while time.monotonic()<deadline:
            a=call('exec',self.node,'node','scripts/healthcheck.js',check=False,timeout=12)
            j=call('exec',self.node,'node','-e',probe,check=False,timeout=12)
            if not a.returncode and not j.returncode:
                h=json.loads(a.stdout.decode().splitlines()[-1]);code,data=json.loads(j.stdout.decode().splitlines()[-1])
                if h.get('whatsapp')=='DISABLED' and h.get('chromium') is False and code==200 and data.get('ok') is True and data.get('transport')=='disabled' and data.get('jvm',{}).get('status')=='up' and data.get('jvm',{}).get('platformEnabled') is True:break
            require(self.node_state(r)['State']['Running'],'datomic-lab-node-exited');time.sleep(1)
        else:raise ValueError('datomic-lab-node-jvm-health-timeout')
        logs=call('logs',self.node,check=False).stdout
        require(b'OFFLINE_SMOKE_CONSTRUCTOR_GUARD_ARMED' in logs and b'OFFLINE_SMOKE_WHATSAPP_IMPORT_GUARDED' in logs and b'OFFLINE_SMOKE_WHATSAPP_CONSTRUCTOR_REFUSED' not in logs,'datomic-lab-constructor-guard')
        proc="const fs=require('node:fs');let browser=0;for(const p of fs.readdirSync('/proc')){if(!/^[0-9]+$/.test(p))continue;try{if(/chrom(e|ium)|puppeteer/i.test(fs.readFileSync('/proc/'+p+'/comm','utf8')))browser++;}catch(e){if(e.code!=='ENOENT'&&e.code!=='ESRCH')throw e;}}console.log(browser);"
        require(call('exec',self.node,'node','-e',proc).stdout.decode().splitlines()[-1]=='0','datomic-lab-browser-absent')
        print('DATOMIC_REAL_APP_HTTP_ONLY_CONNECTED',r,x['Id'],self.images[r],flush=True);return x['Id']
    def client(self,mode):
        self.node_state(self.current)
        r=call('exec','-i',self.node,'node','-',mode,input=(HERE/'datomic_client_lab.cjs').read_bytes(),check=False,timeout=90)
        require(r.returncode==0 and ('DATOMIC_REAL_APPLICATION_CLIENT_PASS '+mode).encode() in r.stdout,'datomic-lab-client-'+mode);print('DATOMIC_REAL_APPLICATION_CLIENT_PASS',mode,flush=True)
    def stop_node(self):
        x=self.node_state(self.current);self.phase('frozen');call('stop','-t','20',self.node)
        y=self.owned('container',self.node);require(y['Id']==x['Id'] and not y['State']['Running'] and not y['State']['OOMKilled'] and y['State']['ExitCode'] in (0,143),'datomic-lab-node-stop')
        call('rm',self.node);require(self.owned('container',self.node,False) is None,'datomic-lab-node-removal');self.current=None
    def stop_bridge(self):
        x=self.bridge_state();require(self.owned('container',self.node,False) is None,'datomic-lab-node-absent-before-bridge-stop');self.phase('frozen')
        call('stop','-t','30',self.bridge);y=self.owned('container',self.bridge);require(y['Id']==x['Id'] and not y['State']['Running'] and not y['State']['OOMKilled'] and y['State']['ExitCode'] in (0,143),'datomic-lab-bridge-stop')
        call('rm',self.bridge);require(not self.volume_users(self.volume),'datomic-lab-storage-released')
    def snapshot(self,mode):
        clone=self.clones[mode];require(not self.volume_users(self.volume) and not self.volume_users(clone),'datomic-lab-snapshot-exclusive')
        self.owned('volume',self.volume);self.owned('volume',clone)
        name='odisseu-datomic-copy-'+mode+'-'+self.id
        call('run','--rm','--pull','never','--name',name,'--label',self.label,'--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--mount','type=volume,source='+self.volume+',target=/snapshot-source,readonly','--mount','type=volume,source='+clone+',target=/data/datomic-local','--entrypoint','sh',self.images['jvm'],'-c','cp -a /snapshot-source/. /data/datomic-local/',timeout=180)
        require(not self.volume_users(self.volume) and not self.volume_users(clone),'datomic-lab-clone-copy-complete')
        name='odisseu-datomic-observe-'+mode+'-'+self.id
        raw=(HERE/'datomic_native_lab.clj').read_text();require(0<len(raw)<16384,'datomic-lab-native-code-size')
        r=call('run','--rm','--pull','never','--name',name,'--label',self.label,'--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--tmpfs','/tmp:rw,nosuid,size=64m','--tmpfs','/app/.cpcache:rw,nosuid,size=16m','--mount','type=volume,source='+clone+',target=/data/datomic-local','-e','ODISSEU_DATOMIC_LAB_ONLY=1','-e','ODISSEU_BRIDGE_SYSTEM='+self.system,'-e','ODISSEU_NATIVE_LAB_MODE='+mode,'--entrypoint','/app/lab-java.sh',self.images['jvm'],'-e',raw,check=False,timeout=180)
        matches=re.findall(rb'^DATOMIC_NATIVE_RESTORED_SNAPSHOT_PASS (cutover|final) ([0-9]+) ([0-9]+) ([a-f0-9]{64}) ([a-f0-9]{64}|unavailable)$',r.stdout,re.M)
        require(r.returncode==0 and len(matches)==1 and matches[0][0].decode()==mode,'datomic-lab-native-copy-proof')
        _,p,q,h,i=matches[0];print('DATOMIC_NATIVE_RESTORED_SNAPSHOT_PASS',mode,p.decode(),q.decode(),h.decode(),i.decode(),flush=True)
        return (int(p),int(q),h.decode(),i.decode())
    def cleanup(self):
        for n in (self.node,self.bridge,*['odisseu-datomic-'+k+'-'+m+'-'+self.id for k in ('copy','observe') for m in ('cutover','final')]):
            if self.owned('container',n,False):call('rm','-f',n,check=False)
        for n in (self.volume,*self.clones.values()):
            if self.owned('volume',n,False):call('volume','rm',n,check=False)
        for t in self.tags.values():
            if self.owned('image',t,False):call('image','rm',t,check=False)
def main():
    require(os.getenv('CI')=='true' and os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('ODISSEU_DATOMIC_LAB_ONLY')=='1','datomic-lab-ci-only')
    with tempfile.TemporaryDirectory(prefix='odisseu-datomic-local-lab-') as td:
        l=Lab(td)
        try:
            mode=os.getenv('ODISSEU_DATOMIC_LAB_MODE','combined');require(mode in ('combined','bridge-only'),'datomic-lab-mode')
            if mode=='bridge-only':
                l.build('jvm',*SOURCES[0]);call('volume','create','--label',l.label,l.volume);l.start_bridge();l.phase('open');l.freeze();l.stop_bridge();print('DATOMIC_LOCAL_BRIDGE_ONLY_DIAGNOSTIC_PASS',flush=True);return
            l.setup();l.phase('open');old=l.start_node('prior');l.client('initial')
            l.freeze();l.client('frozen');l.stop_node();l.stop_bridge()
            before=l.snapshot('cutover');l.start_bridge();l.phase('frozen')
            candidate=l.start_node('candidate');require(candidate!=old,'datomic-lab-candidate-id')
            l.client('frozen');l.resume();l.client('candidate')
            l.freeze();l.client('frozen');l.stop_node()
            prior2=l.start_node('prior');require(prior2 not in (old,candidate),'datomic-lab-rollback-id')
            l.client('frozen');l.resume();l.client('rollback')
            l.freeze();l.stop_node();l.stop_bridge();after=l.snapshot('final')
            require(after[0]>before[0] and after[1]>before[1] and after[2]!=before[2] and (before[3]=='unavailable' and after[3]=='unavailable' or before[3]==after[3]),'datomic-lab-native-continuity')
            print('DATOMIC_LOCAL_ACTUAL_PUBLIC_IMAGE_SWITCH_RESTART_BACKUP_ROLLBACK_PASS',flush=True)
        finally:l.cleanup()
if __name__=='__main__':
    try:main()
    except Exception as exc:
        import traceback
        reason=str(exc) if isinstance(exc,ValueError) and re.fullmatch('[a-z][a-z0-9-]{1,100}',str(exc)) else ''
        print('DATOMIC_LOCAL_LAB_REFUSED',type(exc).__name__,reason,[(pathlib.Path(f.filename).name,f.lineno,f.name) for f in traceback.extract_tb(exc.__traceback__)][-8:],flush=True);raise SystemExit(2)
