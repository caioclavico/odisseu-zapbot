"""Root-local controls extracted from the sealed 0.24.4 drain and Site repin.

No network endpoint, shell, remote path, or automatic retries. The caller
must hold the lifecycle journal lock and independently resolve the exact
host enrollment. No production installation is performed by this module.
"""
from dataclasses import dataclass
from pathlib import Path
import ast,os,re,time,subprocess,json
from plan_contract import require,sha,canonical,decode,matches,HEX64,IMAGE
from candidate_builder import exclusive,sync
from preparation_bridge import directory,read_exact

UNIT='odisseu-contabo-host-controller-v1.service'
TIMER='odisseu-site-telemetry-export.timer'
EXPORT='odisseu-site-telemetry-export.service'
ROLES=('node','writer','writer-tunnel','peer','peer-tunnel','native-reader')
PIN_FIELDS=('enrollmentSha256','claimSha256','topologySha256','node','nodeImage')
STAGE=re.compile(r'ban-[0-9]{4}-v1|release-[a-f0-9]{64}')
def roles(topology):return {k:topology['roles'][k]['id'] for k in ROLES}

@dataclass(frozen=True)
class HostPins:
    host_sha: str
    enrollment: str
    claim: str
    topology: str
    stage: str
    controller_sha: str
    release_proof_sha: str
    exporter_sha: str
    schema_sha: str
    def __post_init__(self):
        require(all(matches(HEX64,x) for x in (self.host_sha,self.enrollment,self.claim,self.topology,self.controller_sha,
                self.release_proof_sha,self.exporter_sha,self.schema_sha)) and matches(STAGE,self.stage),'host-control-pins')

def verify_source(state,expected):
    require(set(expected)=={'instance_id','name','zone'} and
            state=={**expected,'status':'TERMINATED','attachedDiskCount':0},'host-source-not-retired')

def validate_incumbent(p,pins,state,expected_source):
    """Independent host observer must verify code, claim, exact topology and witness."""
    required={'hostSha256','enrollmentSha256','claimSha256','topologySha256','stage','controllerSha256',
              'releaseProofSha256','exporterSha256','schemaSha256','source','topology','controllerPid',
              'controllerActive','writerPid','ready','witnessFresh','releaseMarker'}
    require(set(state)==required and state['hostSha256']==pins.host_sha and
        state['enrollmentSha256']==pins.enrollment==p['current']['enrollmentSha256'] and
        state['claimSha256']==pins.claim==p['current']['claimSha256'] and
        state['topologySha256']==pins.topology==p['current']['topologySha256'] and
        state['stage']==pins.stage and state['controllerSha256']==pins.controller_sha and
        state['releaseProofSha256']==pins.release_proof_sha and state['exporterSha256']==pins.exporter_sha and
        state['schemaSha256']==pins.schema_sha,'host-incumbent-pin')
    verify_source(state['source'],expected_source)
    require(state['controllerActive'] is True and state['ready'] is True and state['witnessFresh'] is True and
            state['releaseMarker'] is True and all(type(state[k]) is int and state[k]>0 for k in ('controllerPid','writerPid')),
            'host-incumbent-inactive')
    t=state['topology'];r=roles(t)
    require(len(set(r.values()))==len(ROLES) and all(matches(HEX64,x) for x in r.values()) and
        sha(canonical(t))==pins.topology and t['roles']['node']['image_id']==p['current']['images']['node'] and
        t['roles']['writer']['image_id']==p['current']['images']['writer'],'host-incumbent-topology')
    return state

def counts(v,phase=None):
    require(set(v)=={'phase','activeWrites','admittedWrites','completedWrites','failedWrites','activeReads'} and
            all(type(v[k]) is int and v[k]>=0 for k in set(v)-{'phase'}) and
            v['failedWrites']==0 and v['admittedWrites']==v['completedWrites']+v['activeWrites'] and
            (phase is None or v['phase']==phase),'host-drain-counters')
    return v

def drain_verified(p,pins,archive,stage,observe,source_expected,writer_http,service,prepared_check,
                   *,stop,source_observe,clock=time.monotonic,pause=time.sleep,owner_uid=0):
    """Single maintenance enter/freeze, then exact controller revocation.

    A durable intent precedes any side effect. Refusal preserves it; never
    repeat the mutation. The exact writer PID must remain unchanged to freeze.
    """
    directory(Path(archive).parent,owner_uid,0o700);directory(Path(stage),owner_uid,0o700)
    require(Path(stage).name==pins.stage,'host-stage-path')
    old=validate_incumbent(p,pins,observe(),source_expected);pid=old['writerPid'];ctrl=old['controllerPid']
    require(counts(writer_http(pid,'status'),'open')['phase']=='open','host-writer-open')
    a=Path(archive);a.mkdir(mode=0o700);sync(a.parent)
    exclusive(a/'intent.json',canonical({'planSha256':sha(canonical(p)),'enrollmentSha256':pins.enrollment,
      'topologySha256':pins.topology,'claimSha256':pins.claim,'writerPid':pid,'controllerPid':ctrl,'releaseAuthority':False}))
    exclusive(a/'topology.json',canonical(old['topology']))
    for unit in (TIMER,EXPORT):stop(unit)
    writer_id=roles(old['topology'])['writer']
    def exact_controller():
        x=service();require(x['state']=='active' and x['pid']==ctrl and x['stage']==pins.stage and x['result']=='success','host-controller-drift')
        require(x['writerRunning'] is True and x['writerPid']==pid and x['writerId']==writer_id,'host-writer-drift')
    exact_controller();verify_source(source_observe(),source_expected)
    writer_http(pid,'enter');deadline=clock()+45
    while True:
        exact_controller();v=counts(writer_http(pid,'status'))
        if v['phase']=='quiescent' and v['activeWrites']==0:break
        require(v['phase']=='draining' and clock()<deadline,'host-draining');pause(1)
    exact_controller();writer_http(pid,'freeze');deadline=clock()+90
    while True:
        exact_controller();v=counts(writer_http(pid,'status'),'frozen')
        require(v['activeWrites']==0,'host-frozen-write')
        if v['activeReads']==0:break
        require(clock()<deadline,'host-frozen-active-read');pause(1)
    exclusive(a/'drain.json',canonical(v));sync(a);exact_controller()
    verify_source(source_observe(),source_expected)
    exclusive(Path(stage)/'REVOKED',b'authorized root lifecycle maintenance\n');sync(Path(stage))
    # Revocation is the point of no return: the admitted controller itself
    # stops holders before exiting. Keep exact controller and writer identity,
    # but permit the original processes to disappear in this intentional
    # stop window. Never permit a different/restarted PID or a state rewind.
    deadline=clock()+90;writer_stopped=False;controller_stopping=False;controller_gone=False
    while True:
        x=service()
        require(x['stage']==pins.stage and x['result']=='success' and x['writerId']==writer_id,'host-revocation-drift')
        state=x['state'];require(state in ('active','deactivating','inactive'),'host-revocation-state')
        require(x['pid'] in (ctrl,0) and (state!='active' or x['pid']==ctrl) and
                (state!='inactive' or x['pid']==0),'host-revocation-controller-pid')
        require(not controller_stopping or state!='active','host-revocation-state-rewind')
        require(not controller_gone or x['pid']==0,'host-revocation-controller-restarted')
        controller_stopping=controller_stopping or state!='active';controller_gone=controller_gone or x['pid']==0
        if x['writerRunning'] is True:
            require(not writer_stopped and x['writerPid']==pid,'host-revocation-writer-restarted')
        else:
            require(x['writerRunning'] is False and x['writerPid']==0,'host-revocation-writer-state')
            writer_stopped=True
        if state=='inactive':
            require(writer_stopped,'host-revocation-writer-not-stopped');break
        require(clock()<deadline,'host-revocation-timeout');pause(1)
    result=prepared_check(old['topology'])
    require(result=={'holdersStopped':roles(old['topology']),'frameAbsent':True,
            'topologyVerified':True,'writerFrozen':True,'nodeQuiescent':True},'host-revocation-unconfirmed')
    # Re-confirm exact stopped authority after the independent prepared proof.
    x=service();require(x=={'state':'inactive','pid':0,'stage':pins.stage,'result':'success',
            'writerPid':0,'writerId':writer_id,'writerRunning':False},'host-post-revocation-drift')
    verify_source(source_observe(),source_expected)
    receipt={'status':'ROOT_DRAIN_FROZEN_NO_RELEASE','planSha256':sha(canonical(p)),
       'enrollmentSha256':pins.enrollment,'drainSha256':sha(canonical(v)),'preparedSha256':sha(canonical(result))}
    return exclusive(a/'drained.json',canonical(receipt))

def repin_source(raw,old,new):
    """Only exact five identity strings change. Enforce one occurrence each,
    string literals only; the Python AST must match mechanically substituted
    expected constants. No generic arbitrary text or regex substitution."""
    require(set(old)==set(new)==set(PIN_FIELDS) and len(set(old.values()))==5 and
        all(matches(IMAGE if k=='nodeImage' else HEX64,v) for d in (old,new) for k,v in d.items()) and
        all(old[k]!=new[k] for k in PIN_FIELDS),'repin-pin-shape')
    require(not set(old.values())&set(new.values()),'repin-alias')
    prior=ast.parse(raw);out=raw
    for k in PIN_FIELDS:
        a,b=old[k],new[k]
        matches_ast=[x for x in ast.walk(prior) if isinstance(x,ast.Constant) and x.value==a]
        require(len(matches_ast)==1 and raw.count(a.encode())==1 and out.count(a.encode())==1,'repin-constant-not-unique')
        matches_ast[0].value=b;out=out.replace(a.encode(),b.encode())
    require(ast.dump(prior)==ast.dump(ast.parse(out)),'repin-ast-change')
    compile(out,'exporter.py','exec');return out

def repin_telemetry(root,archive,pins,old,new,verify_target,service_status,run_dry,publish_once,start_timer,*,owner_uid=0):
    """Repin exact root-local exporter after independent READY/witness/source
    verification. No reactivation after refusal, preserve old pair and intent."""
    root=Path(root);archive=Path(archive);directory(root,owner_uid,0o700)
    require(service_status(TIMER)=='inactive' and service_status(UNIT)=='active' and verify_target(new) is True,
            'repin-target-not-ready')
    raw=read_exact(root/'exporter.py',owner_uid,0o600,1024*1024)
    cfgraw=read_exact(root/'enrollment.json',owner_uid,0o600,32768)
    schema=read_exact(root/'schema.json',owner_uid,0o600,1024*1024)
    require(sha(raw)==pins.exporter_sha and sha(schema)==pins.schema_sha,'repin-file-pin')
    cfg=decode(cfgraw,32768)
    require(cfg['enrollmentSha256']==pins.enrollment==old['enrollmentSha256'] and
            cfg['schemaSha256']==pins.schema_sha,'repin-config')
    out=repin_source(raw,old,new);cfg['enrollmentSha256']=new['enrollmentSha256']
    archive.mkdir(mode=0o700);sync(archive.parent)
    exclusive(archive/'exporter.py',raw);exclusive(archive/'enrollment.json',cfgraw)
    exclusive(archive/'intent.json',canonical({'old':old,'new':new,'exporterSha256':sha(out),'schemaSha256':pins.schema_sha}))
    ex=root/'exporter.next';cf=root/'enrollment.next'
    exclusive(ex,out,0o600);exclusive(cf,canonical(cfg),0o600)
    require(verify_target(new) is True and service_status(TIMER)=='inactive' and
       read_exact(root/'exporter.py',owner_uid,0o600,1024*1024)==raw and
       read_exact(root/'enrollment.json',owner_uid,0o600,32768)==cfgraw,'repin-drift')
    os.replace(ex,root/'exporter.py');os.replace(cf,root/'enrollment.json');sync(root);sync(archive)
    require(run_dry() is True and verify_target(new) is True,'repin-dry-refused')
    require(publish_once() is True,'repin-outbound-refused')
    require(start_timer() is True and service_status(TIMER)=='active','repin-timer-refused')
    return exclusive(archive/'complete.json',canonical({'status':'SITE_TELEMETRY_REPIN_COMPLETE',
       'new':new,'exporterSha256':sha(out),'schemaSha256':pins.schema_sha,'timerActive':True}))

# Fixed local Linux adapters; all subprocess output remains local and contains
# only validated status fields. Token is read only inside the pinned namespace
# helper from the already-enrolled root-only credential file.
# Exact V1 root-private directory and read-only writer bind; a container
# needs mode 0444 only on this admitted token, never on arbitrary credentials.
TOKEN_PATH='/opt/odisseu-contabo-production/secrets/bridge_maintenance_token'
TOKEN_BIND='/run/secrets/bridge_maintenance_token'
TOKEN_METADATA_HELPER=r"""
def exact_token_metadata(p, resolved, parent, s):
 return (p=='/opt/odisseu-contabo-production/secrets/bridge_maintenance_token' and resolved==p
  and stat.S_ISDIR(parent.st_mode) and parent.st_uid==0 and parent.st_gid==0 and stat.S_IMODE(parent.st_mode)==0o700 and parent.st_nlink==2
  and stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_gid==0 and s.st_nlink==1 and s.st_size==65
  and stat.S_IMODE(s.st_mode) in (0o400,0o600,0o444))
"""
HTTP_HELPER=r"""import os,sys,json,pathlib,re,urllib.request,stat
"""+TOKEN_METADATA_HELPER+r"""
mode=sys.argv[1]
assert mode in ('status','enter','freeze','resume')
p=pathlib.Path('/opt/odisseu-contabo-production/secrets/bridge_maintenance_token')
assert p.parent.resolve(strict=True)==p.parent and p.resolve(strict=True)==p
parent=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
 directory=os.fstat(parent)
 fd=os.open(p.name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=parent)
 with os.fdopen(fd,'r') as f:
  assert exact_token_metadata(str(p),str(p.resolve(strict=True)),directory,os.fstat(f.fileno()))
  token=f.read(80).strip()
finally:
 os.close(parent)
assert re.fullmatch('[a-f0-9]{64}',token)
url='http://127.0.0.1:18090/ops/maintenance/'+mode+('?timeoutMs=30000' if mode=='enter' else '')
request=urllib.request.Request(url,headers={'X-A6-Maintenance-Token':token},method='GET' if mode=='status' else 'POST',data=None if mode=='status' else b'')
with urllib.request.urlopen(request,timeout=40) as response:
 x=json.loads(response.read(16384));assert response.status==200 and x['ok'] is True;d=x['data']
 print(json.dumps({k:d.get(k,d.get(v)) for k,v in {'phase':'phase','activeWrites':'active-writes','admittedWrites':'admitted-writes','completedWrites':'completed-writes','failedWrites':'failed-writes','activeReads':'active-reads'}.items()}))
"""
DOCKER=['/usr/bin/docker','--host','unix:///var/run/docker.sock']

def exact_exec_start(raw,pins):
    # systemd's structured ExecStart output is accepted only as one record.
    # No suffix/prefix matches, alternate interpreter, extra argv or multiple
    # commands. The installed controller itself is checked separately.
    path='/opt/odisseu-contabo-production/cutover/'+pins.stage+'/controller.py'
    expected='/usr/bin/python3 -I -B '+path
    require(type(raw) is str and raw.count('{')==1 and raw.count('}')==1 and
        raw.startswith('{ ') and raw.endswith(' }'),'host-execstart-record')
    pairs=[x.strip().split('=',1) for x in raw[2:-2].split(';') if x.strip()]
    require(all(len(x)==2 for x in pairs),'host-execstart-fields')
    fields=dict(pairs);require(len(fields)==len(pairs) and fields.get('path')=='/usr/bin/python3' and
        fields.get('argv[]')==expected and fields.get('ignore_errors')=='no','host-execstart-exact')
    return Path(path)

def exact_writer_token_bind(container):
    mounts=container.get('Mounts')
    require(type(mounts) is list,'host-writer-token-mounts')
    rows=[m for m in mounts if m.get('Destination')==TOKEN_BIND or m.get('Source')==TOKEN_PATH]
    require(len(rows)==1 and rows[0].get('Type')=='bind' and rows[0].get('Destination')==TOKEN_BIND and
        rows[0].get('Source')==TOKEN_PATH and rows[0].get('RW') is False and
        rows[0].get('Propagation') in ('private','rprivate'),'host-writer-token-readonly-bind')
    return True

class LinuxOps:
    """No shell, arbitrary program, or externally supplied namespace PID."""
    def __init__(self,pins,writer_id):
        require(os.geteuid()==0 and sha(os.uname().nodename.encode())==pins.host_sha and
                matches(HEX64,writer_id),'host-linux-identity')
        self.writer_id=writer_id;self.pins=pins
    def run(self,args,timeout=30):
        return subprocess.check_output(args,stderr=subprocess.DEVNULL,timeout=timeout)
    def inspect(self,cid):
        require(matches(HEX64,cid),'host-inspect-id')
        x=json.loads(self.run(DOCKER+['container','inspect',cid]))[0]
        require(x['Id']==cid,'host-inspect-drift');return x
    def writer_http(self,pid,mode):
        require(type(pid) is int and pid>0 and mode in ('status','enter','freeze','resume'),'host-http-mode')
        x=self.inspect(self.writer_id)
        require(x['State']['Running'] and x['State']['Pid']==pid and exact_writer_token_bind(x),'host-http-pid')
        response=json.loads(self.run(['/usr/bin/nsenter','--target',str(pid),'--net','/usr/bin/python3',
                    '-I','-B','-c',HTTP_HELPER,mode],45))
        current=self.inspect(self.writer_id)
        require(current['State']['Running'] and current['State']['Pid']==pid and exact_writer_token_bind(current),'host-http-pid-changed')
        if mode=='status':counts(response)
        else:require(response['phase'] in ('draining','quiescent') if mode=='enter' else response['phase']==('frozen' if mode=='freeze' else 'open'),'host-http-mutation-refused')
        return response
    def service(self):
        fields=dict(x.split('=',1) for x in self.run(['/usr/bin/systemctl','show',UNIT,'-p','ActiveState',
           '-p','MainPID','-p','Result','-p','ExecStart']).decode().splitlines())
        path=exact_exec_start(fields['ExecStart'],self.pins)
        raw=read_exact(path,0,0o400,1024*1024);require(sha(raw)==self.pins.controller_sha,'host-service-controller-code')
        x=self.inspect(self.writer_id)
        require(fields['ActiveState'] in ('active','deactivating','inactive') and fields['Result']=='success','host-service-state')
        w=x['State'];require(type(w['Pid']) is int and type(w['Running']) is bool and
            w['Restarting'] is False and w['Paused'] is False and w['Dead'] is False and w['OOMKilled'] is False and
            ((w['Running'] and w['Status']=='running' and w['Pid']>0) or
             (not w['Running'] and w['Status']=='exited' and w['Pid']==0)),'host-service-writer-state')
        return {'state':fields['ActiveState'],'pid':int(fields['MainPID']),'stage':self.pins.stage,'result':fields['Result'],
               'writerPid':w['Pid'],'writerId':self.writer_id,'writerRunning':w['Running']}
    def stop(self,unit):
        require(unit in (TIMER,EXPORT),'host-stop-unit')
        self.run(['/usr/bin/systemctl','stop',unit]);require(self.status(unit)=='inactive','host-stop-refused')
    def status(self,unit):
        require(unit in (TIMER,EXPORT,UNIT),'host-status-unit')
        return self.run(['/usr/bin/systemctl','show',unit,'-p','ActiveState','--value']).decode().strip()
    def export_dry(self):
        raw=self.run(['/usr/bin/python3','-I','-B','/opt/odisseu-site-telemetry-v1/exporter.py','dry'],45)
        return re.search(rb'(?m)^SITE_TELEMETRY_DRY_PROJECTION_READY_BYTES [1-9][0-9]*$',raw) is not None
    def export_once(self):
        self.run(['/usr/bin/systemctl','start',EXPORT],60)
        fields=dict(x.split('=',1) for x in self.run(['/usr/bin/systemctl','show',EXPORT,'-p','Result','-p','ExecMainStatus']).decode().splitlines())
        return fields=={'Result':'success','ExecMainStatus':'0'}
    def start_timer(self):
        self.run(['/usr/bin/systemctl','start',TIMER],20);return self.status(TIMER)=='active'
