"""Fresh signed authority, exact original plan, and CLI non-replay regression."""
import unittest,sys,types,os
from unittest.mock import patch,Mock
from plan_contract import canonical,sha,decode,Refused,matches,HEX64
import test_emergency_frozen_transition_v1 as fixture
from test_emergency_frozen_authority_v1 import sign,verify
from emergency_frozen_authority_v1 import FrozenPromotion
import emergency_oci_continuation_contract_v1 as c
import emergency_oci_continuation_phase_v1 as cli

def continuation(root,site,p,e,orig,er,ir,now=140):
 from prior_restore_reconciliation_v2 import signed
 from emergency_frozen_transition_v1 import IMAGE_DOMAIN
 v=signed(ir,IMAGE_DOMAIN,verify(root));body={k:'a'*64 for k in c.PINS if k.endswith('Sha256')};body.update(protocol=c.EVIDENCE,kind='root-claimed-supervisor-promotion-continuation-no-release',ticket=p['ticket'],reviewSha256=sha(canonical({k:x for k,x in p.items() if k not in ('action','ticket','approvedAt','expiresAt')})),originalApprovalSha256=sha(orig),originalClaimedAt=100,verifiedImageReceiptSha256=sha(ir),oldProfileSha256=p['profileSha256'],priorIdentity=e['priorIdentity'],parentRootReceiptSha256=p['parentRootReceiptSha256'],parentActivationCompleteSha256=p['parentActivationCompleteSha256'],frozenEvidenceSha256=sha(er),reviewedVerifierSourceSha='b'*40,reviewedVerifierTreeSha='c'*40,newNodeImage=v['newImage'],observedAt=130,releaseAuthority=False)
 ev=sign(root,c.EVIDENCE,body);own={**{k:body[k] for k in c.PINS},'protocol':c.OWNER,'action':'finish-exact-claimed-supervisor-promotion','continuationEvidenceSha256':sha(ev),'approvedAt':135,'expiresAt':now+20};return body,ev,own,sign(site,c.OWNER,own)

class TestContinuation(unittest.TestCase):
 def test_exact_fresh_signature_and_historical_plan_no_expiry_bypass(self):
  t=fixture.TestTransition();t.setUp();f=t.f;b,ev,o,raw=continuation(f.root,f.site,f.p,f.e,t.o,f.er,t.ir);clock=[140]
  self.assertEqual(c.owner(raw,t.vs,ev,t.vr,t.o,f.er,t.ir,clock[0]),(o,b));old=FrozenPromotion(t.o,t.vs,f.er,t.vr,lambda:100,t.ir,f.e['checkpointFloor']);cap=c.ContinuationPromotion(t.o,t.vs,f.er,t.vr,t.ir,f.e['checkpointFloor'],ev,raw,lambda:clock[0]);self.assertEqual(cap.plan,old.plan);self.assertTrue(cap.check(old.plan));clock[0]=o['expiresAt']
  with self.assertRaises(Refused):cap.check(old.plan)
  with self.assertRaises(Refused):FrozenPromotion(t.o,t.vs,f.er,t.vr,lambda:140,t.ir,f.e['checkpointFloor'])
  for k,v in [('reviewSha256','9'*64),('originalClaimedAt',125),('observedAt',124),('newNodeImage','sha256:'+'f'*64),('releaseAuthority',True)]:
   bad=sign(f.root,c.EVIDENCE,{**b,k:v})
   with self.assertRaises(Refused):c.evidence(bad,t.vr,t.o,t.vs,f.er,t.ir,140)
  with self.assertRaises(Refused):c.owner(sign(f.site,c.OWNER,{**o,'action':'release'}),t.vs,ev,t.vr,t.o,f.er,t.ir,140)
  cr={k:'b'*64 for k in c.C_FIELDS if k.endswith('Sha256')};cr.update(protocol=c.COMPLETE,kind='root-claimed-supervisor-promotion-continued-no-release',ticket=o['ticket'],originalApprovalSha256=sha(t.o),continuationEvidenceSha256=sha(ev),continuationApprovalSha256=sha(raw),originalClaimedAt=100,continuationClaimedAt=140,verifiedImageReceiptSha256=sha(t.ir),preparedReceiptSha256=sha(t.rr),releaseAuthority=False)
  self.assertEqual(c.completion(sign(f.root,c.COMPLETE,cr),t.vr,raw,t.vs,ev,t.o,f.er,t.ir,t.rr),cr)
  with self.assertRaises(Refused):c.completion(sign(f.root,c.COMPLETE,{**cr,'continuationClaimedAt':o['expiresAt']}),t.vr,raw,t.vs,ev,t.o,f.er,t.ir,t.rr)
 def test_cli_relay_does_not_mutate_or_replay(self):
  import emergency_oci_continuation_entry_v1 as entry
  from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
  key=Ed25519PrivateKey.generate();d={'kind':cli.KIND,'preparedReceiptEnvelope':'fixture'};flags=types.SimpleNamespace(**{n:getattr(sys.flags,n) for n in dir(sys.flags) if not n.startswith('_') and not callable(getattr(sys.flags,n))}|{'isolated':1,'dont_write_bytecode':True})
  with patch.object(cli.os,'geteuid',return_value=0),patch.object(cli.sys,'flags',flags),patch.object(cli.sys,'argv',['phase','relay-prepared','a'*64,'b'*48]),patch.object(entry,'relay_data',return_value=(d,key)) as rd,patch.object(entry,'continue_promotion') as op,patch.object(entry,'finish_completed') as finish,patch.object(cli,'relay',return_value={'state':'prepared-frozen','preparedReceiptSha256':sha(b'fixture'),'releaseAuthority':False}) as send:
   cli.main();rd.assert_called_once_with('a'*64,'b'*48);op.assert_not_called();finish.assert_not_called();self.assertEqual(decode(decode(send.call_args.args[0])['data'].encode()),d)

from test_claim_promotion_v2 import I,published,promote,exclusive,copy
import test_claim_promotion_v2 as physical_fixture
class FreshContinuationPromotionTest(unittest.TestCase):
 from emergency_witness_image_v1 import BASE_IMAGE
 old_image=BASE_IMAGE
 setUp=physical_fixture.PromotionTest.setUp
 observed=physical_fixture.PromotionTest.observed
 def test_fresh_continuation_cas_and_no_normal_journal(self):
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
  _,ev,_,permission=continuation(root,site,p,e,owner_raw,er,image_raw);cap=c.ContinuationPromotion(owner_raw,verify(site),er,verify(root),image_raw,self.cp,ev,permission,lambda:140);self.p=cap.plan
  new=self.stage.with_name('release-'+sha(canonical(self.p)));self.stage.rename(new);self.stage=new
  (self.stage/'stage-code.json').unlink();hashes={n:sha((self.stage/n).read_bytes()) for n in ('controller.py','prove-release.py','start-frozen.py')};exclusive(self.stage/'stage-code.json',canonical({'status':'NODE_SUCCESSOR_STAGE_CODE_PREPARED_NO_RELEASE','stage':self.stage.name,'planSha256':sha(canonical(self.p)),'releaseAuthority':False,'sourceFenceUnchanged':True,'stageHashes':hashes}))
  calls=[]
  def journal(p,n):calls.append(n);return p==cap.plan and n==PHASE
  def run(emergency):return promote(self.p,self.cp,self.paths,self.d/'archive',self.stage,self.proof,self.oldstage,self.src,lambda:copy.deepcopy(self.ret),self.observed,lambda:copy.deepcopy(self.native),self.api,self.docker,lambda t,c,old:t==self.newtop and c['claim']['writer_container_id']==self.old['writer'],journal,lambda *a:True,self.probe,owner_uid=os.getuid(),emergency=emergency)
  with self.assertRaises(Refused):run(None)
  self.assertEqual(self.docker.removed,[])
  self.assertTrue(matches(HEX64,run(cap)));self.assertTrue(calls and set(calls)=={PHASE});self.assertNotEqual(self.api.read_root_claim()['sha256'],self.oldclaim['sha256']);self.assertEqual(self.docker.removed,[self.old['node']]);self.assertFalse(published(self.paths)['release'][0].exists())
