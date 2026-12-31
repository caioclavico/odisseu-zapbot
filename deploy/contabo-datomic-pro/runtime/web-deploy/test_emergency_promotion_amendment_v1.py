import unittest,os,copy
from plan_contract import canonical,sha,Refused,matches,HEX64
from test_claim_promotion_v2 import I,published,promote,exclusive
import test_claim_promotion_v2 as physical_fixture
from test_emergency_oci_continuation_v1 import continuation
import emergency_oci_continuation_contract_v1 as c
class ActualPartialPromotionAmendment(unittest.TestCase):
 from emergency_witness_image_v1 import BASE_IMAGE
 old_image=BASE_IMAGE
 setUp=physical_fixture.PromotionTest.setUp
 observed=physical_fixture.PromotionTest.observed
 def test_actual_partial_prefix_fresh_amendment_finishes_only_rotate_publish(self):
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
  _,ev,permission_body,permission=continuation(root,site,p,e,owner_raw,er,image_raw);old_time=[140];cap=c.ContinuationPromotion(owner_raw,verify(site),er,verify(root),image_raw,self.cp,ev,permission,lambda:old_time[0]);self.p=cap.plan
  new=self.stage.with_name('release-'+sha(canonical(self.p)));self.stage.rename(new);self.stage=new
  (self.stage/'stage-code.json').unlink();hashes={n:sha((self.stage/n).read_bytes()) for n in ('controller.py','prove-release.py','start-frozen.py')};exclusive(self.stage/'stage-code.json',canonical({'status':'NODE_SUCCESSOR_STAGE_CODE_PREPARED_NO_RELEASE','stage':self.stage.name,'planSha256':sha(canonical(self.p)),'releaseAuthority':False,'sourceFenceUnchanged':True,'stageHashes':hashes}))
  calls=[]
  def journal(p,n):calls.append(n);return p==cap.plan and n==PHASE
  archive=self.d/'archive'
  def expire_on_rotate():
   if (archive/'rotate-claim.intent').exists():old_time[0]=permission_body['expiresAt']
   return copy.deepcopy(self.native)
  def run(emergency):return promote(self.p,self.cp,self.paths,archive,self.stage,self.proof,self.oldstage,self.src,lambda:copy.deepcopy(self.ret),self.observed,expire_on_rotate,self.api,self.docker,lambda t,c,old:t==self.newtop and c['claim']['writer_container_id']==self.old['writer'],journal,lambda *a:True,self.probe,owner_uid=os.getuid(),emergency=emergency)
  with self.assertRaises(Refused):run(None)
  self.assertEqual(self.docker.removed,[])
  with self.assertRaisesRegex(Refused,'emergency-continuation-exact-plan-window'):run(cap)
  self.assertTrue((archive/'rotate-claim.intent').is_file());self.assertFalse((archive/'rotate-claim.done').exists());self.assertEqual(self.api.read_root_claim(),self.oldclaim);self.assertEqual(self.docker.removed,[self.old['node']]);self.assertTrue(all(not path.exists() for path,_ in published(self.paths).values()))
  from emergency_promotion_amendment_tail_v1 import verify_prefix,finish_tail
  from emergency_promotion_amendment_contract_v1 import AmendmentCapability,EVIDENCE,OWNER,PINS,REMAINING
  z=verify_prefix(self.p,self.paths,archive,self.stage,self.proof,self.oldstage,self.api,owner_uid=os.getuid());body={k:'a'*64 for k in PINS if k.endswith('Sha256')};body.update(protocol=EVIDENCE,kind='root-claimed-supervisor-promotion-amendment-no-release',ticket=p['ticket'],reviewSha256=sha(canonical({k:v for k,v in p.items() if k not in ('action','ticket','approvedAt','expiresAt')})),originalApprovalSha256=sha(owner_raw),originalClaimedAt=100,continuationEvidenceSha256=sha(ev),continuationApprovalSha256=sha(permission),continuationClaimedAt=140,planSha256=sha(canonical(self.p)),promotionIntentSha256=z['intentSha256'],completedPhaseInventorySha256=z['prefixSha256'],oldProfileSha256=p['profileSha256'],priorIdentity=i,parentRootReceiptSha256=p['parentRootReceiptSha256'],parentActivationCompleteSha256=p['parentActivationCompleteSha256'],oldClaimSha256=z['oldclaim']['sha256'],newClaimSha256=z['newclaim']['sha256'],newTopologySha256=sha(canonical(z['newtop'])),oldNodeId=z['old']['node'],newNodeId=z['new']['node'],newNodeImage=proof['newImage'],verifiedImageReceiptSha256=sha(image_raw),remainingAction=REMAINING,reviewedAmendmentSourceSha='a'*40,reviewedAmendmentTreeSha='b'*40,observedAt=200,releaseAuthority=False)
  ae=sign(root,EVIDENCE,body);ap={**{k:body[k] for k in PINS},'protocol':OWNER,'action':'finish-exact-claimed-supervisor-rotate-and-publish','amendmentEvidenceSha256':sha(ae),'approvedAt':205,'expiresAt':1200};apraw=sign(site,OWNER,ap);now=[210];acap=AmendmentCapability(owner_raw,verify(site),er,verify(root),image_raw,self.cp,ev,permission,ae,apraw,lambda:now[0]);self.assertTrue(acap.start_window())
  before={n:(archive/n).read_bytes() for n in ('stage-code.intent','stage-code.done','retire-old-node.intent','retire-old-node.done','archive-markers.intent','archive-markers.done','rotate-claim.intent')}
  def finish():return finish_tail(self.p,self.paths,archive,self.stage,self.proof,self.oldstage,self.src,lambda:copy.deepcopy(self.ret),self.observed,lambda:copy.deepcopy(self.native),self.api,self.docker,lambda t,c,old:t==self.newtop and c['claim']['writer_container_id']==self.old['writer'],lambda:True,lambda *a:True,acap,owner_uid=os.getuid())
  now[0]=1200
  with self.assertRaises(Refused):finish()
  self.assertEqual(self.api.read_root_claim(),self.oldclaim);now[0]=210
  self.assertTrue(matches(HEX64,finish()));self.assertEqual(self.api.read_root_claim()['sha256'],z['newclaim']['sha256']);self.assertEqual(self.docker.removed,[self.old['node']]);self.assertFalse(published(self.paths)['release'][0].exists());self.assertEqual(before,{n:(archive/n).read_bytes() for n in before});self.assertTrue((archive/'completed-no-release.json').is_file())
  with self.assertRaises(Refused):finish()
  print('ACTUAL_PARTIAL_PROMOTION_ONLY_REMAINING_CLAIM_AND_PINS_PASS')

class ActualSplitPackages(unittest.TestCase):
 @unittest.skipUnless(os.environ.get('ODISSEU_ACTUAL_AMENDMENT_SPLIT_FIXTURE')=='1','explicit exact split-source Linux fixture')
 def test_actual_three_package_source_imports(self):
  import pathlib,subprocess,tempfile,sys
  from emergency_oci_continuation_provenance_v1 import FILES as supplemental
  from emergency_promotion_amendment_provenance_v1 import FILES as amendment
  here=pathlib.Path(__file__).resolve().parent;repo=here.parents[3];prefix='deploy/contabo-datomic-pro/runtime/web-deploy/'
  def git(*args):return subprocess.check_output(['git','-C',str(repo),*args])
  with tempfile.TemporaryDirectory() as tmp:
   d=pathlib.Path(tmp).resolve();old,sup,am=[d/n for n in ('original','supplement','amendment')]
   for x in (old,sup,am):x.mkdir()
   oldnames={pathlib.Path(x).name for x in git('ls-tree','--name-only','c5270953:'+prefix.rstrip('/')).decode().splitlines() if x.endswith('.py') and not x.startswith('test_')};oldnames.add('topology_guard_wiring.py')
   for n in oldnames:(old/n).write_bytes(git('show','c5270953:'+('deploy/contabo-datomic-pro/runtime/' if n=='topology_guard_wiring.py' else prefix)+n))
   for n in supplemental:(sup/n).write_bytes(git('show','95b16e4e:'+prefix+n))
   for n in amendment:(am/n).write_bytes((here/n).read_bytes())
   code='''import sys,pathlib; old,sup,am=map(pathlib.Path,sys.argv[1:]);sys.path.insert(0,str(am));import emergency_promotion_amendment_phase_v1 as phase; e=phase.preload(old,sup,am);import claim_promotion_v2 as c,node_readmit_staged_v2 as n,emergency_promotion_amendment_tail_v1 as t;assert pathlib.Path(c.__file__).parent==sup and pathlib.Path(n.__file__).parent==sup and pathlib.Path(t.__file__).parent==am and e.finish_tail is t.finish_tail;print("ACTUAL_AMENDMENT_THREE_PACKAGE_SPLIT_IMPORT_ORIGINS_PASS")'''
   subprocess.run([sys.executable,'-I','-B','-c',code,str(old),str(sup),str(am)],check=True)
