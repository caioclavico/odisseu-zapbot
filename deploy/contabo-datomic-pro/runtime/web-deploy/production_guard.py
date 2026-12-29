"""Root-local, read-only evidence for Contabo candidate preparation."""
import hashlib,json,os,pathlib,re,stat,subprocess,sys,types
from plan_contract import require,sha,matches,HEX64
ROOT=pathlib.Path('/opt/odisseu-contabo-production')
CTRL=ROOT/'controller';CUTOVER=ROOT/'cutover';UNIT='odisseu-contabo-host-controller-v1.service'
DOCKER=['/usr/bin/docker','--host','unix:///var/run/docker.sock']
def run(a,timeout=30):return subprocess.check_output(a,stderr=subprocess.DEVNULL,text=True,timeout=timeout).strip()
def service():return dict(l.split('=',1) for l in run(['systemctl','show',UNIT,'-p','ActiveState','-p','MainPID','-p','Result','-p','ExecStart']).splitlines())
def secure(p,digest=None):
 s=p.lstat();require(p.resolve()==p and stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o400,'runtime-proof-metadata');b=p.read_bytes()
 require(digest is None or sha(b)==digest,'runtime-proof-sha')
 return b
def guard():
 require(os.geteuid()==0 and hashlib.sha256(os.uname().nodename.encode('ascii')).hexdigest()=='5b3a1dff1364351302b231a81648b6e878dfc325904672d2efcfaae645a28193','operator')
 if str(CTRL) not in sys.path:sys.path.insert(0,str(CTRL))
 import host_controller as h,physical_claim as c,physical_topology as t,source_status as g
 service0=service();require(service0['ActiveState']=='active' and service0['Result']=='success' and re.fullmatch('[1-9][0-9]*',service0['MainPID']),'controller-inactive')
 paths=set(re.findall(r'/opt/odisseu-contabo-production/cutover/ban-[0-9]{4}-v1/controller\.py',service0['ExecStart']))
 require(len(paths)==1,'controller-stage');controller=pathlib.Path(paths.pop());stage=controller.parent;require(controller.resolve()==controller,'controller-path')
 rec=h._read(stage/'readmission.json');pin=rec['enrollmentSha256'];enr=h._read(CUTOVER/'enrollment.json',pin);claim=c.read_root_claim();pins=c.witness_pins(claim)
 require(enr['claimSha256']==claim['sha256'] and enr['topologySha256']==pins['topology-sha256'],'claim')
 plan=h._read(ROOT/'topology.json',enr['topologySha256']);seal=h._read(stage/'seal.json');ret=h._read(stage/'retirement.json',seal['retirementSha256'])
 require(seal['claimSha256']==claim['sha256'] and seal['controllerSha256']==rec['controllerSha256'] and seal['retirementSha256']==rec['retirementSha256'] and ret['bases']==rec['bases'],'stage-binding')
 steady=types.ModuleType('locally_admitted_steady');exec(compile(secure(controller,rec['controllerSha256']),'local-controller','exec'),steady.__dict__);steady.require_code();steady.historical_closure(h,pins,ret);require(steady.is_retired(steady.source_observation(h._published_source_config(),g)),'source-not-retired')
 proof=types.ModuleType('locally_admitted_proof');exec(compile(secure(stage/'prove-release.py',rec['releaseProofSha256']),'local-proof','exec'),proof.__dict__)
 require(not (stage/'REVOKED').exists() and t.verify_local_preflight(plan,'active')['status']=='TOPOLOGY_VERIFIED_NO_AUTHORITY','topology')
 n=plan['roles']['node'];w=plan['roles']['writer'];require(n['id']==rec['newNode'] and n['image_id']==rec['nodeImage'] and w['id']==rec['newWriter'] and w['image_id']==rec['writerImage'],'role-binding')
 node=proof.inspect(n['id']);writer=proof.inspect(w['id']);require(node['State']['Running'] and writer['State']['Running'] and proof.http(node['State']['Pid'],'node')=={'status':'ok','whatsapp':'READY','chromium':True},'node-not-ready')
 v=proof.http(writer['State']['Pid'],'status');require(v['phase']=='open' and v['failedWrites']==0 and v['admittedWrites']==v['completedWrites']+v['activeWrites'],'writer-not-open')
 proof.frame(pins,plan,ret['bases']);require(service()==service0,'controller-changed')
 version=run(DOCKER+['exec',n['id'],'node','-p','require("/app/package.json").version'])
 require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',version) and rec['status']=='BAN_'+version.replace('.','').zfill(4)+'_READMITTED_NO_RELEASE','version-binding')
 return {'node':n['id'],'nodeImage':n['image_id'],'writerImage':w['image_id'],'enrollmentSha256':pin,'claimSha256':enr['claimSha256'],'topologySha256':enr['topologySha256'],'version':'v'+version}
