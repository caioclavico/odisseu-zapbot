import copy,os,pathlib,sys,tempfile,unittest,subprocess
from claim_promotion_v2 import *
from test_lifecycle_v2 import live,plan,candidate,H,I
from root_node_controls_v2 import ROLES
from plan_contract import Refused
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent.parent))
import physical_claim
class LocalClaim:
 def __init__(self,path):self.path=path;self.ROOT_JOURNAL=path
 def read_root_claim(self):return physical_claim._read_claim(self.path,os.getuid())
 def claim_first_holder(self,c):return physical_claim._record_first(self.path,os.getuid(),c)
 _canonical=staticmethod(physical_claim._canonical)
 witness_pins=staticmethod(physical_claim.witness_pins)
class Docker:
 def __init__(self,ids,new,old_image=I('a')):
  self.old_image=old_image;self.ids=dict(ids);self.ids['staged-node']=new;self.removed=[];self.fail=False
 def inspect(self,k,cid):
  role=next(r for r,v in self.ids.items() if v==cid)
  return {'Id':cid,'Image':self.old_image if role=='node' else I('d') if role=='staged-node' else I('b'),
    'State':{'Status':'exited','Running':False,'Pid':0,'OOMKilled':False},'RestartCount':0,'Config':{'User':'1000'}}
 def call(self,cmd,cid):
  assert cmd=='rm' and self.ids['node']==cid
  self.removed.append(cid);del self.ids['node'];self.ids['node']=self.ids.pop('staged-node')
  if self.fail:raise ValueError('synthetic interrupted after removal')
  return cid.encode()
class PromotionTest(unittest.TestCase):
 old_image=I('a')
 def setUp(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.d=pathlib.Path(t.name).resolve()
  root=self.d/'root';root.mkdir(mode=0o700)
  for n in ('cutover','node-release','witness-public'):(root/n).mkdir(mode=0o700)
  journal=self.d/'claim';journal.mkdir(mode=0o700);self.paths=Paths(root,journal);self.api=LocalClaim(journal)
  self.oldstage=root/'cutover'/'ban-0244-v1';self.oldstage.mkdir(mode=0o700)
  self.proof=self.d/'proof';self.proof.mkdir(mode=0o700)
  self.oldtop={'roles':{k:{'id':H(str(i+1)),'image_id':self.old_image if k=='node' else I('b')} for i,k in enumerate(ROLES)}}
  self.old=roles(self.oldtop);self.new_node=H('9');self.docker=Docker(self.old,self.new_node,self.old_image)
  c={'version':2,'generation':1,'host_id':'synthetic-source','host_boot_id':str(uuid.uuid4()),'storage_id':'synthetic-storage',
   'source_fence_sha256':H('1'),'import_proof_sha256':H('2'),'topology_sha256':sha(canonical(self.oldtop)),
   'instance_id':str(uuid.uuid4()),'lease_id':str(uuid.uuid4()),'writer_container_id':self.old['writer'],'peer_container_id':self.old['peer'],
   'pokemon_db_id':'odisseu-pokemon-synthetic','platform_db_id':'odisseu-platform-synthetic'}
  self.oldclaim=self.api.claim_first_holder(c);pins=self.api.witness_pins(self.oldclaim)
  en={'status':'FINAL_CUTOVER_ENROLLED_NO_RELEASE','claimSha256':self.oldclaim['sha256'],'topologySha256':c['topology_sha256'],
      'sourceFenceSha256':c['source_fence_sha256'],'targetImportSha256':c['import_proof_sha256'],'releaseAuthority':False}
  release={'claimSha256':self.oldclaim['sha256'],'topologySha256':en['topologySha256'],'releaseAuthority':True}
  attempt={'claimSha256':self.oldclaim['sha256'],'topologySha256':en['topologySha256'],'sourceFrozen':True}
  # Real unchanged deployed Node emitter, not a synthetic canonical marker.
  marker=self.d/'actual-node-marker.json';source=pathlib.Path(__file__).resolve().parents[4]/'scripts/lib/a6-maintenance.cjs'
  subprocess.run(['node','-e',"const {create}=require(process.argv[1]);create({file:process.argv[2]}).enter().catch(e=>{process.exitCode=1;});",str(source),str(marker)],check=True,timeout=10,capture_output=True)
  before=marker.read_bytes()
  with self.assertRaisesRegex(Refused,'not-canonical'):decode(before)
  payload={'topology':canonical(self.oldtop),'enrollment':canonical(en),'attempt':canonical(attempt),'before':before,'release':canonical(release),'pins':pin_edn(pins)}
  self.before=before
  for k,(path,mode) in published(self.paths).items():exclusive(path,payload[k],mode)
  self.p=plan(live(),candidate(live('v0.24.5','d','d')));self.p['current'].update(topologySha256=sha(payload['topology']),enrollmentSha256=sha(payload['enrollment']),claimSha256=self.oldclaim['sha256'])
  self.cp=copy.deepcopy(self.p['checkpoint']);self.src={'instance_id':'synth','name':'source','zone':'zone'}
  self.ret={**self.src,'status':'TERMINATED','attachedDiskCount':0}
  oldret={'claimSha256':self.oldclaim['sha256'],'sourceFenceSha256':c['source_fence_sha256'],'targetImportSha256':c['import_proof_sha256'],'bases':{'pokemon-db-basis':1,'platform-db-basis':2}}
  r=exclusive(self.oldstage/'retirement.json',canonical(oldret));cs=exclusive(self.oldstage/'controller.py',b'# old controller');ps=exclusive(self.oldstage/'prove-release.py',b'# old proof');exclusive(self.oldstage/'seal.json',canonical({'claimSha256':self.oldclaim['sha256'],'retirementSha256':r,'controllerSha256':cs}))
  exclusive(self.oldstage/'readmission.json',canonical({'enrollmentSha256':self.p['current']['enrollmentSha256'],'newNode':self.old['node'],'newWriter':self.old['writer'],'newWriterTunnel':self.old['writer-tunnel'],'nodeImage':self.old_image,'writerImage':I('b'),'controllerSha256':cs,'releaseProofSha256':ps}))
  exclusive(self.oldstage/'REVOKED',b'revoked\n');self.probe=exclusive(self.oldstage/'probe-node-hydration.cjs',b'// synthetic\n')
  self.newtop=copy.deepcopy(self.oldtop);self.newtop['roles']['node'].update(id=self.new_node,image_id=I('d'))
  new_digest=exclusive(self.proof/'candidate-topology.json',canonical(self.newtop))
  exclusive(self.proof/'node-staged.json',canonical({'status':'EXACT_NODE_STAGED_NO_RELEASE','releaseAuthority':False,'oldTopologySha256':self.p['current']['topologySha256'],'candidateTopologySha256':new_digest,'newImage':I('d'),'newNode':self.new_node,'oldNode':self.old['node']}))
  self.stage=self.d/('release-'+sha(canonical(self.p)));self.stage.mkdir(mode=0o700)
  hashes={n:exclusive(self.stage/n,b'# synthetic\n') for n in ('controller.py','prove-release.py','start-frozen.py')}
  exclusive(self.stage/'stage-code.json',canonical({'status':'NODE_SUCCESSOR_STAGE_CODE_PREPARED_NO_RELEASE','stage':self.stage.name,'planSha256':sha(canonical(self.p)),'releaseAuthority':False,'sourceFenceUnchanged':True,'stageHashes':hashes}))
  self.native={'checkpoint':self.cp,'nativeIds':{'pokemon':c['pokemon_db_id'],'platform':c['platform_db_id']},'receiptSha256':H('8')}
 def observed(self):
  return {'controllerInactive':True,'frameAbsent':True,'writerFrozen':True,'nodeQuiescent':True,'holdersStopped':copy.deepcopy(self.docker.ids)}
 def run_promotion(self):
  return promote(self.p,self.cp,self.paths,self.d/'archive',self.stage,self.proof,self.oldstage,self.src,lambda:copy.deepcopy(self.ret),self.observed,
     lambda:copy.deepcopy(self.native),self.api,self.docker,lambda t,c,old: t==self.newtop and c['claim']['writer_container_id']==self.old['writer'],
     lambda p,n:True,lambda *a:True,self.probe,owner_uid=os.getuid())
 def test_claim_real_local_cas_preserves_old_journal_and_never_releases(self):
  self.assertTrue(matches(HEX64,self.run_promotion()))
  new=self.api.read_root_claim();self.assertNotEqual(new['sha256'],self.oldclaim['sha256'])
  archived=self.paths.journal.with_name('claim-retired-'+self.oldclaim['sha256'])
  self.assertEqual(physical_claim._read_claim(archived,os.getuid()),self.oldclaim)
  self.assertEqual(new['claim']['writer_container_id'],self.oldclaim['claim']['writer_container_id'])
  self.assertEqual(self.docker.removed,[self.old['node']]);self.assertFalse(published(self.paths)['release'][0].exists())
  self.assertEqual((self.d/'archive'/'preserved-before').read_bytes(),self.before)
  with self.assertRaises(Refused):self.run_promotion()
 def test_malformed_marker_never_removes_or_rotates(self):
  from cold_bootstrap_host_v4 import archived_node_marker
  for b in (canonical(archived_node_marker(self.before)),self.before+b'\n',self.before.replace(b'quiescent"',b'open"'),self.before.replace(b'{',b'{"phase":"quiescent",',1)):
   f=published(self.paths)['before'][0];f.unlink();exclusive(f,b)
   with self.assertRaises(Refused):self.run_promotion()
   self.assertEqual(self.docker.removed,[]);self.assertEqual(self.api.read_root_claim(),self.oldclaim);self.assertFalse((self.d/'archive').exists())
 def test_fail_after_remove_preserves_intent_and_does_not_retry(self):
  self.docker.fail=True
  with self.assertRaises(ValueError):self.run_promotion()
  self.assertTrue((self.d/'archive'/'retire-old-node.intent').exists())
  self.assertFalse((self.d/'archive'/'retire-old-node.done').exists())
  self.assertEqual(self.api.read_root_claim(),self.oldclaim)
  with self.assertRaises(Refused):self.run_promotion()
  self.assertEqual(self.docker.removed,[self.old['node']])
 def test_changed_source_native_or_holder_refuses_before_remove(self):
  self.ret['attachedDiskCount']=1
  with self.assertRaises(Refused):self.run_promotion()
  self.ret['attachedDiskCount']=0;self.native['nativeIds']['pokemon']='alien'
  with self.assertRaises(Refused):self.run_promotion()
  self.native['nativeIds']['pokemon']=self.oldclaim['claim']['pokemon_db_id'];self.docker.ids['writer']=H('7')
  with self.assertRaises(Refused):self.run_promotion()
  self.assertEqual(self.docker.removed,[])
if __name__=='__main__':unittest.main()

class EmergencyPromotionTest(unittest.TestCase):
 from emergency_witness_image_v1 import BASE_IMAGE
 old_image=BASE_IMAGE
 setUp=PromotionTest.setUp
 observed=PromotionTest.observed
 def test_distinct_signed_emergency_cas_and_no_normal_journal(self):
  from emergency_frozen_authority_v1 import FrozenPromotion,EVIDENCE,OWNER,PHASE,PROTOCOL,PINS,O_FIELDS
  from emergency_witness_image_v1 import BASE_SOURCE,FIXED_SOURCE,BASE_IMAGE,OLD,NEW,FIELDS
  from test_emergency_frozen_authority_v1 import sign,verify
  from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
  i={**self.p['current'],'revision':BASE_SOURCE,'version':'v0.24.5','images':{'node':BASE_IMAGE,'writer':I('b')}}
  newstage=self.oldstage.with_name('release-'+'a'*64);self.oldstage.rename(newstage);self.oldstage=newstage
  (self.oldstage/'REVOKED').unlink();exclusive(self.oldstage/'REVOKED',b'authorized root lifecycle maintenance\n')
  root,site=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
  e={k:'a'*64 for k in PINS if k.endswith('Sha256')};e.update(protocol=EVIDENCE,kind='root-exact-runtime-fence-no-release',priorIdentity=i,stage=self.oldstage.name,checkpointFloor=self.cp,nodeId=self.old['node'],writerId=self.old['writer'],observedAt=90,releaseAuthority=False,sealSha256=sha((self.oldstage/'seal.json').read_bytes()),priorReleaseSha256=sha(published(self.paths)['release'][0].read_bytes()),priorReleaseAttemptSha256=sha(published(self.paths)['attempt'][0].read_bytes()),priorNodeMarkerSha256=sha(self.before))
  er=sign(root,EVIDENCE,e);p={k:'a'*64 for k in O_FIELDS if k.endswith('Sha256')};p.update(protocol=PROTOCOL,oldBuilderTreeSha='a'*40,reviewedBuilderTreeSha='b'*40,reviewedExecutorSourceSha='c'*40,action='stage-supervisor-only-frozen',ticket='7'*48,approvedAt=95,expiresAt=125,priorSourceSha=BASE_SOURCE,reviewedSourceSha=FIXED_SOURCE,version='v0.24.5',oldNodeImage=BASE_IMAGE,oldSupervisorSha256=OLD,newSupervisorSha256=NEW,frozenEvidenceSha256=sha(er),releaseAuthority=False,**{k:i[k] for k in ('claimSha256','topologySha256','enrollmentSha256')})
  proof={'status':'EMERGENCY_SUPERVISOR_ONLY_IMAGE_VERIFIED_NO_RELEASE','sourceSha':FIXED_SOURCE,'version':'v0.24.5','oldImage':BASE_IMAGE,'newImage':I('d'),'oldSupervisorSha256':OLD,'newSupervisorSha256':NEW,'copyLayerSha256':'b'*64,'releaseAuthority':False}
  owner_raw=sign(site,OWNER,p)
  from emergency_frozen_transition_v1 import IMAGE_DOMAIN
  image_raw=sign(root,IMAGE_DOMAIN,{**proof,'protocol':IMAGE_DOMAIN,'kind':'root-emergency-supervisor-only-image-verified','ticket':p['ticket'],'ownerApprovalSha256':sha(owner_raw),'frozenEvidenceSha256':sha(er),'artifactSha256':p['artifactSha256']})
  cap=FrozenPromotion(owner_raw,verify(site),er,verify(root),lambda:100,image_raw,self.cp);self.p=cap.plan
  new=self.stage.with_name('release-'+sha(canonical(self.p)));self.stage.rename(new);self.stage=new
  (self.stage/'stage-code.json').unlink();hashes={n:sha((self.stage/n).read_bytes()) for n in ('controller.py','prove-release.py','start-frozen.py')};exclusive(self.stage/'stage-code.json',canonical({'status':'NODE_SUCCESSOR_STAGE_CODE_PREPARED_NO_RELEASE','stage':self.stage.name,'planSha256':sha(canonical(self.p)),'releaseAuthority':False,'sourceFenceUnchanged':True,'stageHashes':hashes}))
  calls=[]
  def journal(p,n):calls.append(n);return p==cap.plan and n==PHASE
  def run(emergency):return promote(self.p,self.cp,self.paths,self.d/'archive',self.stage,self.proof,self.oldstage,self.src,lambda:copy.deepcopy(self.ret),self.observed,lambda:copy.deepcopy(self.native),self.api,self.docker,lambda t,c,old:t==self.newtop and c['claim']['writer_container_id']==self.old['writer'],journal,lambda *a:True,self.probe,owner_uid=os.getuid(),emergency=emergency)
  with self.assertRaises(Refused):run(None)
  self.assertEqual(self.docker.removed,[])
  self.assertTrue(matches(HEX64,run(cap)));self.assertTrue(calls and set(calls)=={PHASE});self.assertNotEqual(self.api.read_root_claim()['sha256'],self.oldclaim['sha256']);self.assertEqual(self.docker.removed,[self.old['node']]);self.assertFalse(published(self.paths)['release'][0].exists())
