"""Concrete independently pinned host evidence for the V2 Node executor.

No Site token or remote-selected code. Reads only local authority/metadata;
GitHub provenance is read-only; native scanner executes fixed admitted source.
This module must be enrolled against a specific host, not copied blindly.
"""
import copy,os,pathlib,re,stat,sys,time,types,subprocess,secrets,json,uuid,base64,tempfile
from plan_contract import require,canonical,decode,sha,matches,HEX64,HEX40,IMAGE
from preparation_bridge import read_exact,directory
from candidate_builder import LocalDocker,exclusive,sync,DOCKER
from node_runtime_v2 import Evidence,Generation
from root_node_controls_v2 import HostPins,ROLES,roles,verify_source,exact_exec_start,LinuxOps
from node_readmit_staged_v2 import stopped
from native_checkpoint_v2 import NativePolicy,verify_native_restore,persist_source_observation,native_id_sha,observation_checkpoint
from github_node_provenance_v2 import verify_candidate_provenance,github_api

ROOT=pathlib.Path('/opt/odisseu-contabo-production')
CTRL=ROOT/'controller';CUT=ROOT/'cutover'
UNIT='odisseu-contabo-host-controller-v1.service'
STAGE=re.compile(r'ban-[0-9]{4}-v1|release-[a-f0-9]{64}')
HOST_CODE=('host_controller.py','physical_claim.py','physical_topology.py','source_status.py','mtls_material.py','native_observation.py','witness_emission.py')
SCANNER=('native_checkpoint_kernel.clj','native_checkpoint_observer.clj','native_checkpoint_source.clj')
# Explicit reviewed production collector/guard pair. A separately signed
# host profile must pin these exact bytes; arbitrary extra modules refuse.
GUARD_MODULE="topology_cycle_guard.py"
GUARDED_TOPOLOGY_SHA="e9e1cee6bf00f2d05af90fb4cd2cca39d920495e2918ef223fec6f67da9422c8"
GUARD_SHA="0c5d4bcc5abacc9faf2691af033d784e876f47aa0e7e41b59c068fd79bbb8445"
DEPLOYED_WITNESS_19S_SHA="5b77f26705dc4b30e13e3abc2a4a44f43069051dfda13d3722a83459fd086b30"
COHERENT_HOST_CODE={
    "physical_topology.py":"61aa73379d51d786aa48743e2c40d27819498725ae63aba4e800e197b2fdca23",
    GUARD_MODULE:"f1a4a2d2a466fb7d7239137efb47dbcffb8b8369fe535fbb0faab4fd27619d8d",
    "holder_kernel_continuity.py":"17e4ae2c73f99d0212a1982f1cf85d424935750bc0913b8fe76396bfb129fc26",
    "coherent_topology_observation.py":"b452ac1bf40fbc00ed67a1306504726a7eefb3f19adb15b6ff06874d5f0da4b6",
}
# Retained exact historical coherent v1 for verification of already sealed
# receipts; new installations must use the current reviewed four-file map.
COHERENT_HOST_CODE_V1=dict(COHERENT_HOST_CODE)
COHERENT_HOST_CODE=dict(COHERENT_HOST_CODE_V1,**{
    "physical_topology.py":"e007cd14496a5ab7437f65eca1a44770ee43fae3f4016e355aebf7e2952551c2",
    "coherent_topology_observation.py":"24bc66275e83355e74249452dc2e090bc08244555f619d67c3ca351ed5ed9fda",
})
def valid_host_code(code):
    if type(code) is not dict or not all(matches(HEX64,v) for v in code.values()):return False
    if set(code)==set(HOST_CODE):return code["physical_topology.py"] not in (GUARDED_TOPOLOGY_SHA,COHERENT_HOST_CODE["physical_topology.py"],COHERENT_HOST_CODE_V1["physical_topology.py"])
    if set(code)==set(HOST_CODE)|{GUARD_MODULE}:
        return (code["physical_topology.py"]==GUARDED_TOPOLOGY_SHA and code[GUARD_MODULE]==GUARD_SHA
                and code["witness_emission.py"]==DEPLOYED_WITNESS_19S_SHA)
    return (set(code)==set(HOST_CODE)|set(COHERENT_HOST_CODE) and
            any(all(code[n]==v for n,v in version.items()) for version in (COHERENT_HOST_CODE,COHERENT_HOST_CODE_V1)) and code["witness_emission.py"]==DEPLOYED_WITNESS_19S_SHA)

def code_bytes(path,digest,limit=1024*1024):
    st=path.lstat();require(path.resolve()==path and stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and
        not st.st_mode&0o022 and 0<st.st_size<=limit,'admitted-host-code-metadata')
    raw=path.read_bytes();require(len(raw)==st.st_size and sha(raw)==digest,'admitted-host-code-pin')
    return raw

def module_from(path,digest,name):
    raw=code_bytes(path,digest);m=types.ModuleType(name);m.__file__=str(path)
    exec(compile(raw,str(path),'exec'),m.__dict__);return m

def phase_marker(path,uid,mode,expected):
    raw=read_exact(path,uid,mode,4096)
    return json.loads(raw)['phase']==expected if path.suffix=='.json' else re.search(rb':phase\s+:'+expected.encode()+rb'(?:\s|,|\})',raw) is not None

# Capture the original stdout before loading any Datomic code. SQL/client
# diagnostics and Clojure println then go only to stderr; the source entry
# emits exact protocol lines explicitly via the original PrintStream.
NATIVE_PROTOCOL_PREFIX=b"""(def scanner-protocol-out System/out)
(System/setOut System/err)
(alter-var-root #'*out* (constantly (java.io.PrintWriter. System/err true)))
"""
NATIVE_FAILURE_STAGES=frozenset(('arguments','credential-metadata','connect','database-identity','schema','current','history','release-connections','fresh-connect','fresh-basis','output'))
NATIVE_FAILURE_CLASSES=frozenset(('memory','sql','missing-file','access-denied','io','unsupported-native-value','native-refusal','other'))
def native_attempt_result(returncode,stdout,stderr,reader_same,*,timeout=False):
    # Never return stderr, stdout, a Java exception message, DB ID, nonce
    # or data. Only fixed enumerated classification and bounded counts.
    require(type(stdout) is bytes and type(stderr) is bytes and type(reader_same) is bool,'native-attempt-types')
    # The process might log before the protocol stream is isolated. A
    # unique strictly formed failed marker in noisy stdout can classify a
    # refusal, but never grants success or relaxes exact native proof parsing.
    markers=[re.fullmatch(rb'NATIVE_SOURCE_CHECKPOINT_REFUSED_NO_RELEASE ([a-z-]+) ([a-z-]+)',line)
             for line in stdout.splitlines() if line.startswith(b'NATIVE_SOURCE_CHECKPOINT_REFUSED_NO_RELEASE')]
    m=markers[0] if returncode==2 and len(markers)==1 else None
    stage,category='unclassified','unclassified'
    if m:
        a,b=m[1].decode('ascii'),m[2].decode('ascii')
        if a in NATIVE_FAILURE_STAGES and b in NATIVE_FAILURE_CLASSES:stage,category=a,b
    low=stderr.lower()
    features={k:v in low for k,v in (
        ('compile',b'syntax error'),('class-not-found',b'classnotfoundexception'),
        ('missing-java',b'could not find or load main class'),('memory',b'outofmemoryerror'),
        ('access',b'permission denied'),('missing-file',b'no such file or directory'),
        ('docker-exec',b'oci runtime exec failed'))}
    accepted=not timeout and returncode==0 and 0<len(stdout)<=8192 and reader_same
    return {'status':'NATIVE_SCANNER_PROCESS_RETURNED_NO_RELEASE' if accepted else 'NATIVE_SCANNER_PROCESS_REFUSED_PRESERVED',
        'exitCode':returncode,'timedOut':timeout,'stdoutBytes':len(stdout),'stderrBytes':len(stderr),
        'readerPidUnchanged':reader_same,'stage':stage,'classification':category,'stderrCategories':features,'releaseAuthority':False}

class Host:
    def __init__(self,base,profile,cfg):
        self.base=pathlib.Path(base);self.profile=profile;self.cfg=cfg;self.docker=LocalDocker()
        require(os.geteuid()==0 and sha(os.uname().nodename.encode())==cfg['hostSha256'],'admitted-host-id')
        require(valid_host_code(cfg['hostCode']),'admitted-host-code-list')
        self.check_code();sys.path.insert(0,str(CTRL))
        import host_controller,physical_claim,physical_topology,source_status,native_observation
        self.h=host_controller;self.c=physical_claim;self.t=physical_topology;self.g=source_status;self.no=native_observation
        for m in (self.h,self.c,self.t,self.g,self.no):require(pathlib.Path(m.__file__).parent==CTRL,'admitted-host-module-path')
        self.native_code={n:code_bytes(self.base/'native-code'/n,cfg['nativeCode'][n],128000) for n in SCANNER}
        self.native_policy=NativePolicy(cfg['postgresImage'],cfg['proImage'],{n:cfg['nativeCode'][n] for n in SCANNER[:2]})
        self.scans=self.base/'native-observations';directory(self.scans,0,0o700)
        self.context_cache=None
    def check_code(self):
        for n,d in self.cfg['hostCode'].items():code_bytes(CTRL/n,d)
    def call(self,args,timeout=30):
        return subprocess.check_output(args,stderr=subprocess.DEVNULL,timeout=timeout)
    def service(self):
        fields=dict(x.split('=',1) for x in self.call(['/usr/bin/systemctl','show',UNIT,'-p','ActiveState','-p','MainPID','-p','Result','-p','ExecStart']).decode().splitlines())
        require(fields['ActiveState'] in ('active','inactive'),'admitted-host-service-state')
        return fields
    def journal(self):
        p=self.base/'journal'/'active.json'
        if not p.exists():return None
        return decode(read_exact(p,0,0o600,65536),65536)
    def identity(self,enrollment,topology,stage,claim):
        initial=self.cfg['initial']
        if stage.name==self.cfg['initialStage']:
            require(enrollment['claimSha256']==initial['claimSha256'] and sha(canonical(enrollment))==initial['enrollmentSha256'] and
                enrollment['topologySha256']==initial['topologySha256'],'admitted-initial-identity')
            candidate={k:initial[k] for k in ('version','revision','images','schemaSha256')}
        else:
            require(stage.name.startswith('release-'),'admitted-generic-stage')
            plan_sha=stage.name.removeprefix('release-');praw=read_exact(self.base/'plans'/(plan_sha+'.json'),0,0o400,65536)
            require(sha(praw)==plan_sha,'admitted-generic-plan-pin')
            p=decode(praw,65536);candidate=p['candidate']
            active=self.journal()
            if active is None or active['planSha256']!=plan_sha:
                rows=[decode(read_exact(f,0,0o600,65536),65536) for f in self.base.joinpath('journal').glob('*-complete.json')]
                require(any(x['planSha256']==plan_sha and x['sourceSha']==candidate['revision'] and x['state']=='complete' and x['phase']=='completed' for x in rows),'admitted-generic-terminal')
        require(candidate['images']=={k:topology['roles'][k]['image_id'] for k in ('node','writer')},'admitted-image-identity')
        return {**candidate,'enrollmentSha256':sha(canonical(enrollment)),'topologySha256':enrollment['topologySha256'],'claimSha256':claim['sha256']}
    def locate_stage(self,enrollment):
        pin=sha(canonical(enrollment));found=[]
        for d in CUT.iterdir():
            if not STAGE.fullmatch(d.name) or not d.is_dir():continue
            file=d/'readmission.json'
            if file.exists():
                r=self.h._read(file)
                if r.get('enrollmentSha256')==pin:found.append((d,r))
        require(len(found)==1,'admitted-stage-unique')
        return found[0]
    def context(self):
        self.check_code()
        en=self.h._read(CUT/'enrollment.json');claim=self.c.read_root_claim();pins=self.c.witness_pins(claim)
        require(en['claimSha256']==claim['sha256'] and en['topologySha256']==pins['topology-sha256'] and
                en['releaseAuthority'] is False,'admitted-claim-pin')
        top=self.h._read(ROOT/'topology.json',en['topologySha256']);stage,r=self.locate_stage(en)
        seal=self.h._read(stage/'seal.json');ret=self.h._read(stage/'retirement.json',seal['retirementSha256'])
        require(seal['claimSha256']==claim['sha256'] and seal['controllerSha256']==r['controllerSha256'] and seal['retirementSha256']==r['retirementSha256'] and
          ret['bases']==r['bases'] and r['status'] in (self.cfg['initialStatus'],'NODE_SUCCESSOR_READMITTED_NO_RELEASE') and
          r['newNode']==top['roles']['node']['id'] and r['newWriter']==top['roles']['writer']['id'] and r['newWriterTunnel']==top['roles']['writer-tunnel']['id'] and
          r['nodeImage']==top['roles']['node']['image_id'] and r['writerImage']==top['roles']['writer']['image_id'],'admitted-stage-pin')
        steady=module_from(stage/'controller.py',r['controllerSha256'],'admitted_steady')
        proof=module_from(stage/'prove-release.py',r['releaseProofSha256'],'admitted_release_proof')
        steady.require_code();steady.historical_closure(self.h,pins,ret)
        expected=self.cfg['sourceExpected'];source=steady.source_observation(self.h._published_source_config(),self.g);verify_source(source,expected)
        id=self.identity(en,top,stage,claim)
        result={'enrollment':en,'claim':claim,'pins':pins,'top':top,'stage':stage,'receipt':r,'retirement':ret,
                'steady':steady,'proof':proof,'source':source,'identity':id}
        self.context_cache=result;return result
    def hostpins(self,x):
        i=x['identity'];return HostPins(self.cfg['hostSha256'],i['enrollmentSha256'],i['claimSha256'],i['topologySha256'],x['stage'].name,
           x['receipt']['controllerSha256'],x['receipt']['releaseProofSha256'],
           self.exporter_hash(),self.cfg['telemetrySchemaSha256'])
    def exporter_hash(self):
        p=pathlib.Path('/opt/odisseu-site-telemetry-v1/exporter.py')
        raw=read_exact(p,0,0o600,1024*1024)
        # Initial exporter pin or exact latest successful root repin receipt.
        if sha(raw)==self.cfg['initialExporterSha256']:return sha(raw)
        for f in self.base.glob('transactions/*/repin/complete.json'):
            r=decode(read_exact(f,0,0o400,32768),32768)
            if r['status']=='SITE_TELEMETRY_REPIN_COMPLETE' and r['exporterSha256']==sha(raw):return sha(raw)
        require(False,'admitted-exporter-unpinned')
    def native_ids(self,x):
        c=x['claim']['claim'];return {'pokemon':c['pokemon_db_id'],'platform':c['platform_db_id']}
    def cached_checkpoint(self,x,bases,evidence_sha,*,exact=True):
        pointer=self.base/'native-cache.json'
        if not pointer.exists():return None
        raw=read_exact(pointer,0,0o400,4096);p=decode(raw)
        require(set(p)=={'nonce','receiptSha256'} and matches(HEX64,p['nonce']) and matches(HEX64,p['receiptSha256']),'admitted-cache-pointer')
        n=p['nonce'];detail_raw=read_exact(self.scans/n/('native-source-'+n+'.json'),0,0o400,32768)
        require(sha(detail_raw)==p['receiptSha256'],'admitted-cache-pin')
        d=decode(detail_raw,32768);cp=observation_checkpoint(d['observations'])
        require(cp==d['checkpoint'] and d['status']=='NATIVE_SOURCE_CHECKPOINT_VERIFIED_NO_RELEASE' and d['releaseAuthority'] is False,'admitted-cache-native')
        require(cp['databases']=={k:native_id_sha(v) for k,v in self.native_ids(x).items()},'admitted-cache-native-identity')
        if exact and cp['basis']!=bases:return None
        require(all(bases[k]>=cp['basis'][k] for k in cp['basis']),'admitted-live-basis-regression')
        require(all(bases[k]>=x['retirement']['bases'][k+'-db-basis'] for k in ('pokemon','platform')),'admitted-cache-basis-regression')
        require(sha(canonical({k:r['schema'] for k,r in d['observations'].items()}))==self.cfg['initial']['schemaSha256'],'admitted-schema-drift')
        # Native immutable basis + exact DB identity independently freshly
        # observed. Only reuse the full history commitment for this exact basis.
        require(matches(HEX64,evidence_sha),'admitted-fresh-basis-proof')
        if not exact:
            # Explicit historical commitment, NOT a digest of newer live
            # bases. The caller separately returns the signed witness.
            return {'checkpoint':cp,'nativeIds':self.native_ids(x),'receiptSha256':p['receiptSha256']}
        rec={'status':'NATIVE_CACHED_EXACT_BASIS_VERIFIED_NO_RELEASE','sourceReceiptSha256':p['receiptSha256'],
             'freshBasisEvidenceSha256':evidence_sha,'checkpoint':cp,'releaseAuthority':False}
        file=self.scans/('reuse-'+secrets.token_hex(32)+'.json')
        digest=exclusive(file,canonical(rec));sync(self.scans)
        return {'checkpoint':cp,'nativeIds':self.native_ids(x),'receiptSha256':digest,'receiptFile':file}
    def signed_bases(self,x):
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        from witness_emission import payload_bytes
        pub=read_exact(ROOT/'witness-public'/'public.der',0,0o444,256)
        require(sha(pub)==self.cfg['witnessPublicSha256'],'admitted-witness-key-pin')
        for _ in range(2):
            raw=read_exact(ROOT/'witness-public'/'frame.edn',0,0o444,8192)
            m=re.fullmatch(rb'\{:payload "([A-Za-z0-9+/=]+)" :signature "([A-Za-z0-9+/=]+)"\}\n',raw)
            require(m,'admitted-witness-frame')
            payload=base64.b64decode(m[1],validate=True);sig=base64.b64decode(m[2],validate=True);load_der_public_key(pub).verify(sig,payload)
            pairs=[line.split('=',1) for line in payload.decode('ascii').splitlines()[1:]]
            f=dict(pairs);require(len(f)==len(pairs) and all(f.get(k)==str(v) for k,v in x['pins'].items()),'admitted-witness-pins')
            seq=int(f['sequence']);issued=int(f['issued-at-ms']);expires=int(f['expires-at-ms'])
            require(seq>0 and expires-issued==19000,'admitted-witness-lease')
            b={k:x['pins'][k] for k in ('pokemon-db-id','platform-db-id')}
            b.update({k:int(f[k]) for k in ('pokemon-db-basis','platform-db-basis')})
            require(payload_bytes(x['pins'],seq,issued,expires,b)==payload,'admitted-witness-canonical')
            if issued<=int(time.time()*1000)<expires:
                return {k:int(f[k+'-db-basis']) for k in ('pokemon','platform')},sha(payload)
        require(False,'admitted-witness-expired')
    def scan(self,x,*,capture_schema=False):
        """Full committed history read only on explicit coordinator phases.
        A stopped reader is temporarily observed only after exact frozen
        prepared topology checks, and stopped before returning.
        """
        top=x['top'];item=top['roles']['native-reader'];cid=item['id'];reader=self.docker.inspect('container',cid)
        require(reader['Id']==cid and reader['Image']==item['image_id']==self.cfg['proImage'],'admitted-native-reader')
        # Scanner source bytes are fixed root-reviewed public code, never data
        # or artifact instructions. Run in the already credential-limited
        # reader namespace; no password enters argv/stdout.
        started=not reader['State']['Running']
        if not started:
            b,receipt=self.signed_bases(x);cached=self.cached_checkpoint(x,b,receipt)
            if cached is not None:return cached
        if started:
            self.verify_frozen(x,allow_staged=True)
            self.archive_native_markers(x)
            require(self.docker.call('start',cid).decode().strip()==cid,'admitted-native-start')
            deadline=time.monotonic()+60
            while not (ROOT/'native-proof'/'ready.txt').exists():
                require(self.docker.inspect('container',cid)['State']['Running'] and time.monotonic()<deadline,'admitted-native-warmup');time.sleep(.5)
        try:
            current=self.docker.inspect('container',cid)
            if started:
                b=self.no.observe(ROOT/'native-requests',ROOT/'native-proof',x['pins'],timeout=30,warmup=True)
                cached=self.cached_checkpoint(x,{k:b[k+'-db-basis'] for k in ('pokemon','platform')},sha(canonical(b)))
                if cached is not None:return cached
            require(current['State']['Running'] and current['Image']==item['image_id'],'admitted-reader-drift')
            # Native reader memory limit and measured free capacity must allow
            # the extra bounded JVM without endangering witness renewal.
            require(current['HostConfig']['Memory']>=1536*1024*1024,'admitted-reader-memory-budget')
            cp=self.docker.call('exec','--user','10001:10001','--workdir','/opt/datomic',cid,'/opt/datomic/bin/classpath').strip()
            require(0<len(cp)<65536 and sha(cp)==self.cfg['nativeClasspathSha256'] and b'\n' not in cp,'admitted-native-classpath')
            nonce=secrets.token_hex(32)
            # clojure.main stdin has the same local source semantics as three
            # pinned -i files; explicitly return to user namespace afterwards.
            program=NATIVE_PROTOCOL_PREFIX+self.native_code[SCANNER[0]]+b"\n(in-ns 'user)\n"+self.native_code[SCANNER[1]]+b'\n'+self.native_code[SCANNER[2]]
            args=DOCKER+['exec','-i','--user','10001:10001','--workdir','/opt/datomic',cid,'/opt/java/openjdk/bin/java',
             '-Xms128m','-Xmx768m','--enable-native-access=ALL-UNNAMED','-cp',cp.decode('ascii'),'clojure.main','-',nonce]
            job=self.scans/nonce;job.mkdir(mode=0o700);sync(self.scans)
            intent={'status':'NATIVE_SOURCE_SCAN_INTENT_NO_RELEASE','readerIdSha256':sha(cid.encode('ascii')),
                'imageId':item['image_id'],'classpathSha256':sha(cp),'scannerSha256':sha(program),'releaseAuthority':False}
            exclusive(job/'scan-intent.json',canonical(intent));sync(job)
            print('NATIVE_SCAN_ATTEMPT_STARTED_NO_RELEASE',sha(canonical(intent)),flush=True)
            try:
                result=subprocess.run(args,input=program,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
                reader_same=self.docker.inspect('container',cid)['State']['Pid']==current['State']['Pid']
                detail=native_attempt_result(result.returncode,result.stdout,result.stderr,reader_same)
            except subprocess.TimeoutExpired as err:
                detail=native_attempt_result(None,err.stdout or b'',err.stderr or b'',False,timeout=True)
            except (OSError,subprocess.SubprocessError):
                detail=native_attempt_result(None,b'',b'',False)
            exclusive(job/'scan-result.json',canonical(detail));sync(job)
            print('NATIVE_SCAN_PROCESS_RESULT',canonical(detail).decode('ascii'),flush=True)
            require(detail['status']=='NATIVE_SCANNER_PROCESS_RETURNED_NO_RELEASE','admitted-native-scan')
            mins={k:x['retirement']['bases'][k+'-db-basis'] for k in ('pokemon','platform')}
            observation=persist_source_observation(job,result.stdout,nonce,self.native_ids(x),minimum_basis=mins,owner_uid=0)
            observation['receiptFile']=job/('native-source-'+nonce+'.json')
            detail=decode(read_exact(job/('native-source-'+nonce+'.json'),0,0o400,32768),32768)
            schema_digest=sha(canonical({k:r['schema'] for k,r in detail['observations'].items()}))
            if capture_schema:observation['schemaSha256']=schema_digest
            else:require(schema_digest==self.cfg['initial']['schemaSha256'],'admitted-native-schema-drift')
            tmp=self.base/('.native-cache-'+nonce);exclusive(tmp,canonical({'nonce':nonce,'receiptSha256':observation['receiptSha256']}));os.replace(tmp,self.base/'native-cache.json');sync(self.base)
            if started:
                # Leave exactly the prior observer protocol markers expected
                # by sealed start script; fresh native IDs/bases must match.
                p=self.no.observe(ROOT/'native-requests',ROOT/'native-proof',x['pins'],timeout=30,warmup=True)
                require(all(p[k+'-db-basis']==observation['checkpoint']['basis'][k] for k in ('pokemon','platform')),'admitted-native-basis-bracket')
            return observation
        finally:
            if started:
                self.h._stop_exact(top,'native-reader')
                self.verify_frozen(x,allow_staged=True)

    def archive_native_markers(self,x):
        ready=ROOT/'native-proof'/'ready.txt';req=ROOT/'native-requests'/'request.txt'
        require(read_exact(ready,10001,0o600,128)==b'READY_NO_AUTHORITY\n','admitted-native-ready')
        raw=read_exact(req,0,0o444,128);m=re.fullmatch(rb'nonce=([a-f0-9]{64})\n',raw);require(m,'admitted-native-request')
        response=ready.parent/(m[1].decode()+'.txt');expected={ready}
        if response.exists():
            self.no.parse_response(self.no._read(response,10001),m[1].decode(),x['pins']);expected.add(response)
        require(set(ready.parent.iterdir())==expected and set(req.parent.iterdir())=={req},'admitted-native-markers')
        archive=self.scans/('markers-'+secrets.token_hex(24));archive.mkdir(mode=0o700)
        for p in expected|{req}:os.rename(p,archive/p.name);sync(p.parent)
        sync(archive)

    def transaction(self):
        s=self.journal()
        require(s is not None,'admitted-active-transaction')
        return self.base/'transactions'/s['planSha256']
    def source(self,x):
        state=x['steady'].source_observation(self.h._published_source_config(),self.g)
        verify_source(state,self.cfg['sourceExpected']);return state
    def marker_frozen(self):
        p=ROOT/'state'/'bridge-maintenance.edn';m=stat.S_IMODE(p.lstat().st_mode)
        require(m in (0o600,0o644),'admitted-writer-marker-mode')
        return phase_marker(p,10001,m,'frozen')
    def node_quiescent(self):
        return phase_marker(ROOT/'node-data'/'a6-maintenance.json',1000,0o600,'quiescent')
    def staged_top(self,x):
        s=self.journal()
        if s is None or s['phase']!='candidate_readmitted':return None
        f=self.transaction()/'staged'/'candidate-topology.json'
        if not f.exists():return None
        new=decode(read_exact(f,0,0o400,1024*1024),1024*1024)
        old=x['top']
        if new==old:return None
        expected=copy.deepcopy(old);expected['roles']['node']=new['roles']['node']
        require(expected==new and old['roles']['node']['id']!=new['roles']['node']['id'],'admitted-staged-delta')
        return new
    def verify_frozen(self,x,allow_staged=False):
        require(self.service()['ActiveState']=='inactive' and not (ROOT/'witness-public'/'frame.edn').exists() and
                self.marker_frozen() and self.node_quiescent(),'admitted-prepared-fence')
        self.source(x)
        top=x['top'];new=self.staged_top(x) if allow_staged else None
        if new is None:
            require(self.t.verify_local_preflight(top,'prepared')['status']=='TOPOLOGY_VERIFIED_NO_AUTHORITY','admitted-prepared-topology')
            return roles(top)
        snap=self.t.collect_local_inventory(new);ids={c['Id'] for c in snap['containers']}
        old_n=top['roles']['node']['id'];new_n=new['roles']['node']['id'];c=copy.deepcopy(x['claim']['claim'])
        c.update(topology_sha256=sha(canonical(new)),instance_id=str(uuid.uuid4()),lease_id=str(uuid.uuid4()))
        provisional={'status':'CLAIMED_NO_AUTHORITY','claim':c,'sha256':sha(self.c._canonical(c))}
        if old_n in ids:
            require(self.t.verify_topology(top,x['claim'],{**snap,'containers':[v for v in snap['containers'] if v['Id']!=new_n]},'prepared')['status']=='TOPOLOGY_VERIFIED_NO_AUTHORITY','admitted-old-full-topology')
        require(self.t.verify_topology(new,provisional,{**snap,'containers':[v for v in snap['containers'] if v['Id']!=old_n]},'prepared')['status']=='TOPOLOGY_VERIFIED_NO_AUTHORITY','admitted-new-full-topology')
        return {**roles(top),'staged-node':new_n} if old_n in ids else roles(new)
    def native_observe(self):
        # During claim rollover enrollment/topology are intentionally absent.
        # Keep the independently verified previous context only under the
        # exact active candidate-readmitted journal; everything physical is
        # then rechecked against staged inventory before reader observation.
        s=self.journal()
        if s and s['phase']=='candidate_readmitted' and self.context_cache is not None:
            x=self.context_cache;require(s['planSha256'] in self.transaction().name,'admitted-promotion-context')
        else:x=self.context()
        return self.scan(x)
    def exact_pg(self,state):
        i=state.get('identity',state);top=self.h._read(ROOT/'topology.json',i['topologySha256']);p=top['roles']['postgres']
        require(p['image_id']==self.cfg['postgresImage'] and matches(HEX64,p['id']),'admitted-pg')
        return p['id'],p['image_id']
    def native_restore(self,folder,raw,snapshot,restored,before):
        return verify_native_restore(folder,raw,snapshot,restored,before,policy=self.native_policy,
                   code={k:self.native_code[k] for k in SCANNER[:2]})
    def observe_phase(self):
        x=self.context();svc=self.service();top=x['top'];id=x['identity'];app=roles(top)
        active=svc['ActiveState']=='active'
        if active:
            pins=self.hostpins(x);require(exact_exec_start(svc['ExecStart'],pins)==x['stage']/'controller.py' and
               svc['Result']=='success' and svc['MainPID'].isdigit() and int(svc['MainPID'])>0 and
               self.t.verify_local_preflight(top,'active')['status']=='TOPOLOGY_VERIFIED_NO_AUTHORITY','admitted-active')
            wp=self.docker.inspect('container',app['writer']);np=self.docker.inspect('container',app['node'])
            require(wp['State']['Running'] and np['State']['Running'],'admitted-active-holders')
            v=LinuxOps(pins,app['writer']).writer_http(wp['State']['Pid'],'status')
            n=x['proof'].http(np['State']['Pid'],'node')
            ready=n=={'status':'ok','whatsapp':'READY','chromium':True}
            child=n.get('class') in ('URLError','ConnectionRefusedError')
            frame=x['proof'].frame(x['pins'],top,x['retirement']['bases'])
            require(matches(HEX64,frame),'admitted-active-witness')
        else:
            self.verify_frozen(x)
            # The current exact root transaction's drain receipt is preserved
            # before stopping. After new admission unchanged writer is still
            # frozen; no counters are invented.
            v=decode(read_exact(self.transaction()/'drain'/'drain.json',0,0o400,32768),32768)
            require(v['phase']=='frozen' and v['activeWrites']==v['activeReads']==v['failedWrites']==0,'admitted-stopped-drain')
            ready=False;child=True;frame=None
        release=ROOT/'node-release'/'release.json'
        marker=False
        if release.exists():
            marker=decode(read_exact(release,0,0o444,4096))=={'claimSha256':id['claimSha256'],'topologySha256':id['topologySha256'],'releaseAuthority':True}
            require(marker,'admitted-release-marker-drift')
        if active and v['phase']=='open':
            bases,evidence=self.signed_bases(x);obs=self.cached_checkpoint(x,bases,evidence,exact=False)
            require(obs is not None,'admitted-live-no-verified-checkpoint')
            nl={'kind':'signed-witness','databases':obs['checkpoint']['databases'],'basis':bases,'evidenceSha256':evidence}
        else:
            obs=self.scan(x)
            if active:
                bases,evidence=self.signed_bases(x);require(bases==obs['checkpoint']['basis'],'admitted-frozen-signed-basis')
                nl={'kind':'signed-witness','databases':obs['checkpoint']['databases'],'basis':bases,'evidenceSha256':evidence}
            else:nl={'kind':'native-observation','databases':obs['checkpoint']['databases'],'basis':obs['checkpoint']['basis'],'evidenceSha256':obs['receiptSha256']}
        self.source(x)
        if active:frame=x['proof'].frame(x['pins'],top,x['retirement']['bases']);require(matches(HEX64,frame),'admitted-post-scan-witness')
        fresh=False
        try:
            cfg=decode(read_exact(pathlib.Path('/opt/odisseu-site-telemetry-v1/enrollment.json'),0,0o600,32768))
            fresh=(cfg['enrollmentSha256']==id['enrollmentSha256'] and cfg['schemaSha256']==self.cfg['telemetrySchemaSha256'] and
                self.call(['/usr/bin/systemctl','show','odisseu-site-telemetry-export.timer','-p','ActiveState','--value']).strip()==b'active')
        except (FileNotFoundError,KeyError):pass
        return {'identity':id,'checkpoint':obs['checkpoint'],'nativeLive':nl,'sourceRetired':True,'writerPhase':v['phase'],'ready':ready,'childAbsent':child,
            **{k:v[k] for k in ('activeReads','activeWrites','admittedWrites','completedWrites','failedWrites')},
            'releaseMarker':marker,'telemetryFresh':fresh,'witnessFresh':frame is not None,'receiptSha256':obs['receiptSha256']}
    def observe(self):
        s=self.observe_phase();x=self.context()
        require(s['identity']==x['identity'],'admitted-live-drift')
        return {'identity':s['identity'],'checkpoint':s['checkpoint'],'nativeLive':s['nativeLive'],'ready':s['ready'],'sourceRetired':s['sourceRetired'],
            'writerOpen':s['writerPhase']=='open','node':x['top']['roles']['node']['id']}
    def github(self):
        # Read locally enrolled least-privilege credential only during real
        # execution. Never store, return or print its value.
        token=read_exact(self.base/'identity'/'github-read-token',0,0o400,512).decode('ascii').strip()
        return github_api(token)
    def provenance(self,q,a,s,policy):
        return verify_candidate_provenance(q,a,s,policy,api=self.github(),expected_workflow_sha=self.profile['workflowSha256'],
           expected_builder_tree=self.profile['builderTreeSha'])
    def master(self,source,version,images):
        a=self.github()('/repos/caioclavico/odisseu-zapbot/git/ref/heads/master')
        return a.get('object',{}).get('sha')==source
    def prior(self,p):
        # Concrete Site Node profile does not accept rollback.
        return p['operation']=='publish' and p['current']['schemaSha256']==p['candidate']['schemaSha256']
    def legacy_terminal(self,digest,state):
        from canonical_lineage_v2 import lineage
        r,_,local_receipt=lineage(digest)
        if local_receipt is not None:
            live=local_receipt['current'];i=state['identity']
            require(live['enrollmentSha256']==i['enrollmentSha256'] and live['claimSha256']==i['claimSha256'] and
                live['topologySha256']==i['topologySha256'] and live['nodeImage']==i['images']['node'] and
                live['writerImage']==i['images']['writer'],'admitted-canonical-live')
        return (digest==self.profile['priorLegacyReceiptSha256'] and r['state']=='complete' and r['phase']=='completed' and
            r['ticket']==self.cfg['legacyTicket'] and r['sourceSha']==state['identity']['revision'] and r['version']==state['identity']['version'] and
            state['identity']==self.cfg['initial'] and state['ready'] is True and state['writerOpen'] is True and state['sourceRetired'] is True)

    def live_light(self,x):
        svc=self.service();pins=self.hostpins(x);top=x['top'];app=roles(top)
        require(svc['ActiveState']=='active' and svc['Result']=='success' and
          exact_exec_start(svc['ExecStart'],pins)==x['stage']/'controller.py' and
          self.t.verify_local_preflight(top,'active')['status']=='TOPOLOGY_VERIFIED_NO_AUTHORITY','admitted-light-topology')
        v=self.docker.inspect('container',app['writer']);n=self.docker.inspect('container',app['node'])
        require(v['State']['Running'] and n['State']['Running'],'admitted-light-holder')
        status=LinuxOps(pins,app['writer']).writer_http(v['State']['Pid'],'status')
        ready=x['proof'].http(n['State']['Pid'],'node')=={'status':'ok','whatsapp':'READY','chromium':True}
        frame=x['proof'].frame(x['pins'],top,x['retirement']['bases']);require(matches(HEX64,frame),'admitted-light-frame')
        marker=decode(read_exact(ROOT/'node-release'/'release.json',0,0o444,4096))
        require(marker=={'claimSha256':x['identity']['claimSha256'],'topologySha256':x['identity']['topologySha256'],'releaseAuthority':True},
                'admitted-light-release-marker')
        return {'identity':x['identity'],'ready':ready,'writerOpen':status['phase']=='open','sourceRetired':True,'node':app['node']}
    def protected_observation_window(self,x,folder,scan_action):
        # Explicit owner-approved maintenance window via bootstrap flag or signed proof ticket.
        # The runtime controller and all holders remain running; no release
        # token, enrollment, claim or topology is changed by this path.
        from observation_window_v2 import observe_window
        pinned=x['identity'];app=roles(x['top']);reader=x['top']['roles']['native-reader']['id']
        def current_authority():
            cur=self.context();require(cur['identity']==pinned,'window-enrollment-current')
            l=self.live_light(cur);svc=self.service()
            holder={}
            for name,cid in (('writer',app['writer']),('node',app['node']),('native-reader',reader)):
                inspect=self.docker.inspect('container',cid)
                require(inspect['Id']==cid and inspect['Image']==cur['top']['roles'][name]['image_id'] and
                    inspect['State']['Running'] and inspect['State']['Pid']>0,'window-exact-holder')
                holder[name]={'idSha256':sha(cid.encode('ascii')),'pid':inspect['State']['Pid']}
            raw=read_exact(ROOT/'node-release'/'release.json',0,0o444,4096)
            b,d=self.signed_bases(cur)
            return {'stable':{'identity':pinned,'controllerPid':int(svc['MainPID']),'holders':holder,
                        'releaseMarkerSha256':sha(raw)},'witnessFresh':True,'nodeRunning':True,'ready':l['ready']}
        before=current_authority()
        writer_pid=before['stable']['holders']['writer']['pid'];ops=LinuxOps(self.hostpins(x),app['writer'])
        def authority():
            cur=current_authority();require(cur['stable']==before['stable'],'window-exact-authority');return cur
        def witness():
            b,d=self.signed_bases(x);return {'bases':b,'witnessSha256':d}
        initial_jobs=set(self.scans.iterdir())
        def terminal():
            rows=set(self.scans.iterdir())-initial_jobs
            jobs={f for f in rows if f.is_dir()}
            if any(not f.is_dir() and not re.fullmatch('reuse-[a-f0-9]{64}\\.json',f.name) for f in rows):return False
            if not jobs:return True # no durable intent: scanner was not launched
            if len(jobs)!=1:return False
            job=next(iter(jobs))
            if not job.is_dir() or not (job/'scan-intent.json').exists() or not (job/'scan-result.json').exists():return False
            r=decode(read_exact(job/'scan-result.json',0,0o400,32768))
            return (type(r['exitCode']) is int and r['timedOut'] is False and r['readerPidUnchanged'] is True and
                 r['stage']!='fresh-basis' and r['releaseAuthority'] is False)
        return observe_window(folder,authority=authority,status=lambda:ops.writer_http(writer_pid,'status'),
            mutate=lambda mode:ops.writer_http(writer_pid,mode),witness=witness,
            scan=scan_action,scan_terminal=terminal)

    def enrollment_observation_window(self,x):
        return self.protected_observation_window(x,self.base/'observation-window',lambda:self.scan(x,capture_schema=True))

    def proof_snapshot_window(self,folder,state):
        # Called only after the signed proof ticket has durably claimed its
        # explicit observation-window authorization. Resume before restore.
        x=self.context();require(x['identity']==state['identity'],'admitted-proof-window-current')
        from proof_operations import snapshot_dump,resource_guard
        from observation_window_v2 import verify_window_receipt
        folder=pathlib.Path(folder);window=folder/'observation-window'
        def capture():
            obs=self.scan(x)
            resource_guard(folder);pg,_=self.exact_pg(state);raw,snapshot=snapshot_dump(pg,folder)
            later=self.scan(x)
            require(later['checkpoint']==obs['checkpoint'],'observation-window-native-basis-drift')
            return {**obs,'raw':raw,'snapshot':snapshot}
        result=self.protected_observation_window(x,window,capture)
        digest=sha(read_exact(window/'window-complete.json',0,0o400,32768))
        require(verify_window_receipt(window,digest,result['receiptSha256'],checkpoint=result['checkpoint'],snapshot=result['snapshot']),'admitted-proof-window-receipt')
        f=result.pop('receiptFile');require(f.is_absolute() and f.resolve(strict=True)==f and self.scans in f.parents,'admitted-proof-source-receipt-path')
        raw=read_exact(f,0,0o400,32768);r=decode(raw,32768)
        require(sha(raw)==result['receiptSha256'] and r['checkpoint']==result['checkpoint'] and
            r['status'] in ('NATIVE_SOURCE_CHECKPOINT_VERIFIED_NO_RELEASE','NATIVE_CACHED_EXACT_BASIS_VERIFIED_NO_RELEASE') and
            r['releaseAuthority'] is False,'admitted-proof-source-receipt')
        exclusive(folder/'native-source-evidence.json',raw);sync(folder)
        return {**result,'windowReceiptSha256':digest}

    def heartbeat(self):
        x=self.context();s=self.live_light(x);bases,_=self.signed_bases(x)
        return {**s,'checkpointBasis':bases,'databases':{k:native_id_sha(v) for k,v in self.native_ids(x).items()}}
    def consumed(self,p,terminal,live):
        f=self.base/'transactions'/terminal['planSha256']/terminal['planSha256']/'completed.json'
        raw=read_exact(f,0,0o400,32768);r=decode(raw,32768)
        return (terminal['phase']=='completed' and terminal['state']=='complete' and
            terminal['planSha256']==sha(canonical(p)) and terminal['receipts'][-1]=={'phase':'completed','sha256':sha(raw)} and
            r['identity']==live['identity'] and all(r['identity'][k]==p['candidate'][k] for k in ('revision','version','images','schemaSha256')) and
            live['ready'] is True and live['writerOpen'] is True and live['sourceRetired'] is True and
            (live.get('databases',live.get('nativeLive',{}).get('databases'))==r['checkpoint']['databases']) and
            all(live.get('checkpointBasis',live.get('nativeLive',{}).get('basis',{}))[k]>=r['checkpoint']['basis'][k] for k in ('pokemon','platform')))
    def reconcile(self,p,records):
        # Every prior terminal has immutable exact root phase receipts; no
        # unproved terminal may be silently ignored. Current live admission
        # is checked separately by Lifecycle.
        for terminal in records:
            path=self.base/'plans'/(terminal['planSha256']+'.json')
            raw=read_exact(path,0,0o400,65536)
            require(sha(raw)==terminal['planSha256'],'admitted-prior-plan-pin')
            prior=decode(raw,65536)
            for rec in terminal['receipts']:
                phase=self.base/'transactions'/terminal['planSha256']/terminal['planSha256']/(rec['phase']+'.json')
                require(sha(read_exact(phase,0,0o400,32768))==rec['sha256'],'admitted-prior-phase-pin')
            require(prior['sourceSha']==terminal['sourceSha'],'admitted-prior-source')
        return True
    def generation(self,p):
        x=self.context();i=x['identity'];require(i==p['current'],'admitted-generation-current')
        pins=self.hostpins(x);top=x['top'];app=roles(top)
        def incumbent():
            c=self.context();require(c['identity']==i,'admitted-generation-incumbent')
            l=self.live_light(c);svc=self.service();wp=self.docker.inspect('container',app['writer'])
            return {'hostSha256':pins.host_sha,'enrollmentSha256':pins.enrollment,'claimSha256':pins.claim,'topologySha256':pins.topology,
            'stage':pins.stage,'controllerSha256':pins.controller_sha,'releaseProofSha256':pins.release_proof_sha,
            'exporterSha256':pins.exporter_sha,'schemaSha256':pins.schema_sha,'source':c['source'],'topology':top,
            'controllerPid':int(svc['MainPID']),'controllerActive':True,'writerPid':wp['State']['Pid'],
            'ready':l['ready'],'witnessFresh':True,'releaseMarker':True}
        def observer_stopped():
            known=self.verify_frozen(x,allow_staged=True)
            return {'controllerInactive':True,'frameAbsent':True,'writerFrozen':True,'nodeQuiescent':True,'holdersStopped':known}
        def staged_observation():
            # Before create intent require complete incumbent topology. During
            # creation validate exact stopped incumbent IDs and immediately
            # validate both complete candidate/old inventories afterwards.
            if not (self.transaction()/'staged'/'node-create-intent.json').exists():self.verify_frozen(x)
            require(self.service()['ActiveState']=='inactive' and self.marker_frozen() and self.node_quiescent() and
              not (ROOT/'witness-public'/'frame.edn').exists(),'admitted-stage-frozen')
            require(self.c.read_root_claim()==x['claim'] and all(stopped(self.docker.inspect('container',cid)) for cid in app.values()),'admitted-stage-old-holders')
            qr=self.transaction()/'drain'/'drained.json';receipt=decode(read_exact(qr,0,0o400,32768))
            return {'source':self.source(x),'controllerInactive':True,'frameAbsent':True,'drainVerified':receipt['status']=='ROOT_DRAIN_FROZEN_NO_RELEASE',
                'topologySha256':i['topologySha256'],'enrollmentSha256':i['enrollmentSha256'],'claimSha256':i['claimSha256'],'holdersStopped':app}
        def validate_staged(new,old_node):
            from claim_promotion_v2 import PhysicalInventoryVerifier
            c=copy.deepcopy(x['claim']['claim']);c.update(topology_sha256=sha(canonical(new)),instance_id=str(uuid.uuid4()),lease_id=str(uuid.uuid4()))
            r={'status':'CLAIMED_NO_AUTHORITY','claim':c,'sha256':sha(self.c._canonical(c))}
            return PhysicalInventoryVerifier(self.t,top,x['claim'])(new,r,old_node)
        def verify_prepared(plan):
            require(plan==top and self.verify_frozen(x)==app,'admitted-drain-prepared')
            return {'holdersStopped':app,'frameAbsent':True,'topologyVerified':True,'writerFrozen':True,'nodeQuiescent':True}
        def historical(newpins,ret):
            if newpins==x['pins']:return x['steady'].historical_closure(self.h,newpins,ret)['status']=='SOURCE_FENCED_AND_IMPORT_PARITY_VERIFIED_NO_AUTHORITY'
            d=self.transaction()/('release-'+sha(canonical(p)));s=decode(read_exact(d/'stage-code.json',0,0o400,32768))
            m=module_from(d/'controller.py',s['stageHashes']['controller.py'],'admitted_successor_steady')
            m.require_code();return m.historical_closure(self.h,newpins,ret)['status']=='SOURCE_FENCED_AND_IMPORT_PARITY_VERIFIED_NO_AUTHORITY'
        def seccomp(path,options):
            return code_bytes(pathlib.Path(path),self.cfg['seccompSha256']) is not None and sha(canonical(options))==self.cfg['seccompOptionsSha256']
        def target(new):
            y=self.context();live=self.live_light(y);j=y['identity']
            return new=={'enrollmentSha256':j['enrollmentSha256'],'claimSha256':j['claimSha256'],'topologySha256':j['topologySha256'],
                'node':y['top']['roles']['node']['id'],'nodeImage':j['images']['node']} and live['ready'] is True and live['writerOpen'] is True
        template=self.cfg['template']
        return Generation(pins,top,x['stage'],self.cfg['sourceExpected'],lambda:self.source(x),incumbent,observer_stopped,
            verify_prepared,staged_observation,validate_staged,seccomp,lambda *a:False,historical,target,self.c,self.t,
            self.base/'templates',template['hashes'],template['priorClaim'],template['priorBases'],template['stage'],template['status'],
            template['frozenMarker'],self.cfg['probeSha256'],pathlib.Path('/opt/odisseu-site-telemetry-v1'),
            {'enrollmentSha256':i['enrollmentSha256'],'claimSha256':i['claimSha256'],'topologySha256':i['topologySha256'],
             'node':app['node'],'nodeImage':i['images']['node']})
def enroll(base,profile):
    raw=read_exact(pathlib.Path(base)/'host-profile.json',0,0o400,32768);require(sha(raw)==profile['hostProfileSha256'],'admitted-host-profile-pin')
    cfg=decode(raw,32768)
    keys={'hostSha256','hostCode','nativeCode','postgresImage','proImage','nativeClasspathSha256','initial','initialStage','initialStatus',
        'sourceExpected','telemetrySchemaSha256','initialExporterSha256','witnessPublicSha256','legacyTicket','seccompSha256','seccompOptionsSha256','template','probeSha256'}
    require(set(cfg)==keys and set(cfg['nativeCode'])==set(SCANNER) and
        all(matches(HEX64,cfg[k]) for k in ('hostSha256','nativeClasspathSha256','telemetrySchemaSha256','initialExporterSha256','witnessPublicSha256','seccompSha256','seccompOptionsSha256','probeSha256')) and
        re.fullmatch('[a-f0-9]{48}',cfg['legacyTicket']) and STAGE.fullmatch(cfg['initialStage']),'admitted-host-profile-shape')
    h=Host(base,profile,cfg)
    return Evidence(h.observe,h.observe_phase,h.native_observe,h.native_restore,h.exact_pg,h.provenance,h.master,
              h.prior,h.reconcile,h.consumed,h.generation,h.legacy_terminal,h.heartbeat,h.proof_snapshot_window)
