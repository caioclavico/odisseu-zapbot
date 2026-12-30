import base64,copy,os,tempfile,unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from prior_restore_reconciliation_v2 import *
from plan_contract import Refused
from test_lifecycle_v2 import H,R,NOW,live,candidate,plan

def envelope(key,protocol,p):
    b=canonical(p);return canonical({'payload':b.decode(),'signature':base64.b64encode(key.sign(protocol.encode()+b'\n'+b)).decode()})
def verify(key):
    def v(b,s):
        try:key.public_key().verify(s,b);return True
        except Exception:return False
    return v
class PriorRestoreTest(unittest.TestCase):
 def setUp(self):
    self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
    self.j=Journal(Path(self.tmp.name).resolve(),os.getuid())
    self.site=Ed25519PrivateKey.generate();self.root=Ed25519PrivateKey.generate()
    self.l=live();old=self.l['identity']
    # Real physical_claim._canonical, not the release-plan serializer.
    import importlib.util
    spec=importlib.util.spec_from_file_location('physical_claim_fixture',Path(__file__).resolve().parent.parent/'physical_claim.py')
    physical=importlib.util.module_from_spec(spec);spec.loader.exec_module(physical)
    top={'roles':{'node':{'id':H('a')}}};old['topologySha256']=sha(canonical(top))
    c1=dict(version=2,generation=1,host_id='synthetic-host',host_boot_id='10000000-0000-0000-0000-000000000001',
        storage_id='synthetic-storage',source_fence_sha256=H('a'),import_proof_sha256=H('b'),topology_sha256=old['topologySha256'],
        instance_id='10000000-0000-0000-0000-000000000002',lease_id='10000000-0000-0000-0000-000000000003',
        writer_container_id=H('d'),peer_container_id=H('e'),pokemon_db_id='odisseu-pokemon-synthetic',platform_db_id='odisseu-platform-synthetic')
    c2={**c1,'instance_id':'10000000-0000-0000-0000-000000000004','lease_id':'10000000-0000-0000-0000-000000000005'}
    self.physical=physical
    old['claimSha256']=sha(physical._canonical(c1))
    self.l['node']=H('a');self.p=plan(self.l,candidate(live('v0.24.5','9','9')))
    self.failed={'ticket':'1'*48,'planSha256':sha(canonical(self.p)),'sourceSha':self.p['sourceSha'],'version':self.p['version'],'announcement':'none','claimedAt':NOW-10,'phase':'writer_drained','state':'failed-preserved','reason':'manual-reconciliation-required','receipts':[{'phase':k,'sha256':H('a')} for k in PHASES]}
    self.c={k:self.p[k] for k in ('current','candidate','sourceSha','version','profileSha256','checkpoint')}
    self.c.update(stage='proved',releaseAuthority=False,proofsSha256=sha(canonical(self.p['proofs'])),proofTicket='2'*48,prepareTicket='3'*48)
    f=sha(canonical(self.failed));self.new={**old,'claimSha256':sha(physical._canonical(c2)),'enrollmentSha256':H('8')}
    self.r={'failed-active':self.failed,'failed-plan':self.p,
      'intent':{'status':'PRIOR_0245_DRAIN_RECOVERY_INTENT_NO_RELEASE','oldIdentity':old,'planSha256':self.failed['planSha256'],'oldClaimSha256':old['claimSha256'],'failedReleaseSha256':f,'releaseAuthority':False},
      'readmitted':{'status':'PRIOR_0245_SAME_HOLDERS_READMITTED_NO_RELEASE','failedReleaseSha256':f,'oldClaimSha256':old['claimSha256'],'newClaimSha256':self.new['claimSha256'],'enrollmentSha256':self.new['enrollmentSha256'],'topologySha256':old['topologySha256'],'checkpoint':self.p['checkpoint'],'releaseAuthority':False},
      'old-topology':top,'old-claim':{'status':'CLAIMED_NO_AUTHORITY','sha256':old['claimSha256'],'claim':c1},'new-claim':{'status':'CLAIMED_NO_AUTHORITY','sha256':self.new['claimSha256'],'claim':c2},
      'native-checkpoint':{'checkpoint':self.p['checkpoint'],'receiptSha256':H('f'),'releaseAuthority':False},
      'release.complete':{'status':'PRIOR_0245_WHATSAPP_READY_NO_CANDIDATE','failedReleaseSha256':f,'enrollmentSha256':self.new['enrollmentSha256'],'releaseLogSha256':H('a'),'freshProofSha256':H('b'),'releaseAuthority':False},
      'telemetry-complete':{'status':'PRIOR_0245_TELEMETRY_RECOVERED','failedReleaseSha256':f,'releaseAuthority':False,'timerActive':True,'new':{'enrollmentSha256':self.new['enrollmentSha256'],'claimSha256':self.new['claimSha256'],'topologySha256':old['topologySha256'],'node':H('a'),'nodeImage':old['images']['node']},'exporterSha256':H('b'),'schemaSha256':H('c')}}
    self.l['identity']=self.new
    self.q={'protocol':PROTOCOL,'action':'reconcile-prior-restored','ticket':'4'*48,'profileSha256':self.p['profileSha256'],'failedReleaseTicket':self.failed['ticket'],'failedReleaseSha256':f,'planSha256':self.failed['planSha256'],'candidateProofSha256':sha(canonical(self.c)),'priorReleaseReceiptSha256':H('3'),'newEvidenceSha256':H('4'),'oldBaselineSha256':H('5'),'newProfileSha256':H('6'),'newCodeManifestSha256':H('7'),'newBaselineSha256':H('2'),'oldBuilderTreeSha':R('3'),'newBuilderTreeSha':R('4'),'reviewedSourceSha':R('8'),'approvedAt':NOW-1,'expiresAt':NOW+60,'releaseAuthority':False}
    self.repin()
    with self.j.lock():
      self.j._write('active.json',self.failed,True);self.j._write('candidate-pipeline-active.json',self.c,True);self.j._write('candidate-proved-'+self.c['proofTicket']+'.json',self.c,True);self.j._write(self.failed['ticket']+'.json',{**self.failed,'phase':'claimed','receipts':[]},True)
 def repin(self):
    self.raw={k:canonical(v) for k,v in self.r.items()};self.q['recoveryEvidenceSha256']=sha(canonical({k:sha(v) for k,v in self.raw.items()}))
 def run_stage(self,physical=lambda *a:H('a'),new=lambda *a:H('4'),clock=lambda:NOW):
    return stage(self.j,envelope(self.site,PROTOCOL,self.q),verify(self.site),self.p['profileSha256'],lambda:(self.p,self.raw,self.l),physical,new,clock,self.root.sign,verify(self.root))
 def second(self):
    first=copy.deepcopy(self.r);second=copy.deepcopy(first)
    firstid=copy.deepcopy(self.new)
    self.r['readmitted']['stage']='release-'+H('a')
    second['old-claim']=copy.deepcopy(first['new-claim'])
    c={**second['old-claim']['claim'],'instance_id':'10000000-0000-0000-0000-000000000006','lease_id':'10000000-0000-0000-0000-000000000007'}
    d=physical_claim_digest(c);self.new={**firstid,'claimSha256':d,'enrollmentSha256':H('7')}
    second['new-claim']={'status':'CLAIMED_NO_AUTHORITY','sha256':d,'claim':c}
    second['intent'].update(oldIdentity=firstid,oldClaimSha256=firstid['claimSha256'])
    second['readmitted'].update(oldClaimSha256=firstid['claimSha256'],newClaimSha256=d,enrollmentSha256=H('7'),stage='release-'+H('b'))
    second['release.complete']['enrollmentSha256']=H('7')
    second['telemetry-complete']['new'].update(claimSha256=d,enrollmentSha256=H('7'))
    second['telemetry-complete']['exporterSha256']=H('c')
    self.r.update({'second/'+k:v for k,v in second.items()})
    self.l['identity']=self.new;self.repin()
 def test_second_chain_signed_current_no_fake_completion(self):
    self.second()
    r=signed(self.run_stage(),ROOT_PROTOCOL,verify(self.root))
    self.assertEqual(r['current'],self.new);self.assertFalse(r['releaseAuthority'])
    self.assertFalse(list(self.j.path.glob('*-complete.json')))
    self.assertEqual(decode((self.j.path/'active.json').read_bytes()),self.failed)
 def test_second_chain_rejects_unlinked_claim(self):
    self.second();self.r['second/old-claim']=copy.deepcopy(self.r['old-claim']);self.repin()
    with self.assertRaises(Refused):self.run_stage()
 def test_second_chain_rejects_actual_holder_drift(self):
    self.second();c=self.r['second/new-claim']['claim'];c['writer_container_id']=H('f')
    d=physical_claim_digest(c);self.r['second/new-claim']['sha256']=d
    self.r['second/readmitted']['newClaimSha256']=d;self.r['second/telemetry-complete']['new']['claimSha256']=d
    self.l['identity']['claimSha256']=d;self.repin()
    with self.assertRaisesRegex(Refused,'prior-reconcile-second-same-holders'):self.run_stage()
 def test_second_chain_no_fallback_partial_ledger(self):
    self.second();del self.r['second/telemetry-complete'];self.repin()
    with self.assertRaises(Refused):self.run_stage()
 def test_signed_no_release_fresh_prior(self):
    before=(self.j.path/'active.json').read_bytes();c=(self.j.path/'candidate-pipeline-active.json').read_bytes()
    r=signed(self.run_stage(),ROOT_PROTOCOL,verify(self.root));self.assertFalse(r['releaseAuthority']);self.assertEqual(r['current'],self.new)
    self.assertEqual((self.j.path/'active.json').read_bytes(),before);self.assertEqual((self.j.path/'candidate-pipeline-active.json').read_bytes(),c)
    self.assertFalse(list(self.j.path.glob('*-complete.json')))
    with self.assertRaises(Refused):self.run_stage()
 def test_actual_physical_digest_and_no_lf_rejection(self):
    for k in ('old-claim','new-claim'):
      c=self.r[k]
      self.assertEqual(physical_claim_digest(c['claim']),sha(self.physical._canonical(c['claim'])))
      self.assertNotEqual(physical_claim_digest(c['claim']),sha(canonical(c['claim'])))
      self.assertEqual(c['sha256'],physical_claim_digest(c['claim']))
    self.r['new-claim']['sha256']=sha(canonical(self.r['new-claim']['claim']));self.repin()
    with self.assertRaises(Refused):self.run_stage()
 def test_physical_claim_holder_drift_refuses_even_with_correct_digest(self):
    c=self.r['new-claim']['claim'];c['writer_container_id']=H('f')
    digest=physical_claim_digest(c)
    self.r['new-claim']['sha256']=digest
    self.r['readmitted']['newClaimSha256']=digest
    self.r['telemetry-complete']['new']['claimSha256']=digest
    self.l['identity']['claimSha256']=digest
    self.repin()
    with self.assertRaisesRegex(Refused,'prior-reconcile-same-holders'):self.run_stage()
 def test_wrong_candidate_or_new_image_refuses(self):
    self.l['identity']={**self.new,'images':self.p['candidate']['images']}
    with self.assertRaises(Refused):self.run_stage()
 def test_tampered_telemetry_and_expiry_refuse(self):
    self.r['telemetry-complete']['timerActive']=False;self.repin()
    with self.assertRaises(Refused):self.run_stage()
    self.r['telemetry-complete']['timerActive']=True;self.repin()
    with self.assertRaises(Refused):self.run_stage(clock=lambda:NOW+60)
    self.assertFalse(list(self.j.path.glob('prior-reconcile-*')))
 def test_wrong_new_profile_evidence_refuses(self):
    with self.assertRaises(Refused):self.run_stage(new=lambda *a:H('0'))
 def test_failure_after_claim_preserved(self):
    calls=[0]
    def phys(*a):
      calls[0]+=1
      return H('a') if calls[0]==1 else H('b')
    with self.assertRaises(Refused):self.run_stage(physical=phys)
    self.assertTrue(list(self.j.path.glob('prior-reconcile-*-intent.json')));self.assertFalse(list(self.j.path.glob('prior-reconcile-*-terminal.json')))
    with self.assertRaises(Refused):self.run_stage()

class ReenrollmentTest(unittest.TestCase):
 def test_same_source_baseline_profile_and_hashes_only(self):
    from test_profile_transition_v2 import pub
    from node_successor_v2 import REQUIRED
    from test_node_successor_v2 import files,FIXTURE
    from github_node_pack_v2 import ENROLLMENT
    from github_node_provenance_v2 import REPO,REPO_ID
    k=Ed25519PrivateKey.generate();bp,bpin=pub(k)
    oldid=live()['identity'];new={**oldid,'claimSha256':H('7'),'enrollmentSha256':H('8')}
    oh={'initial':oldid,'initialStage':'ban-0245-v1','initialStatus':'BAN_READMITTED','initialExporterSha256':H('a'),'other':'frozen'}
    nh={**oh,'initial':new,'initialStage':'release-'+H('8'),'initialStatus':'NODE_SUCCESSOR_READMITTED_NO_RELEASE','initialExporterSha256':H('b')}
    old={'protocol':'odisseu-contabo-local-node-service-v2','capabilities':['node'],'slots':REQUIRED,'fixtureSha256':sha(FIXTURE),'evidenceSha256':H('a'),
      'hostProfileSha256':sha(canonical(oh)),'priorLegacyReceiptSha256':H('c'),'siteSPKI':bp,'siteKeySha256':bpin,'workflowSha256':H('e'),'builderTreeSha':R('d')}
    rr={k:canonical({}) for k in RECOVERY_FILES};rr['readmitted']=canonical({'stage':nh['initialStage']});rr['telemetry-complete']=canonical({'exporterSha256':nh['initialExporterSha256']})
    evidence_sha=sha(canonical({k:sha(v) for k,v in rr.items()}))
    nxt={**old,'evidenceSha256':H('f'),'hostProfileSha256':sha(canonical(nh)),'priorRestoreEvidenceSha256':evidence_sha}
    data={k:v for k,v in files('0.24.4').items() if k in REQUIRED}
    base={'protocol':ENROLLMENT,'repository':REPO,'repositoryId':REPO_ID,'previousSourceSha':new['revision'],'previousVersion':new['version'],
          'slots':old['slots'],'fixtureSha256':old['fixtureSha256'],'profileSha256':sha(canonical(old)),'baselineFileHashes':{k:sha(v) for k,v in data.items()}}
    oldb=envelope(k,ENROLLMENT,base);manifest=canonical({'protocol':'synthetic-review'});p={'profileSha256':sha(canonical(old)),'newProfileSha256':sha(canonical(nxt)),
        'newCodeManifestSha256':sha(manifest),'priorReleaseReceiptSha256':old['priorLegacyReceiptSha256'],'reviewedSourceSha':R('1'),'recoveryEvidenceSha256':evidence_sha,'oldBaselineSha256':sha(oldb),'oldBuilderTreeSha':old['builderTreeSha'],'newBuilderTreeSha':nxt['builderTreeSha']}
    def run(newb,read=lambda k,policy:data[k],review=lambda *a:True):
      return reenrollment_evidence(p,new,H('9'),canonical(old),canonical(nxt),canonical(oh),canonical(nh),oldb,envelope(k,ENROLLMENT,newb),manifest,rr,bp,bpin,review,read)
    nb={**base,'profileSha256':p['newProfileSha256']};p['newBaselineSha256']=sha(envelope(k,ENROLLMENT,nb));self.assertTrue(matches(HEX64,run(nb)))
    with self.assertRaises(Refused):run({**nb,'previousVersion':'v0.24.5'})
    with self.assertRaises(Refused):run(nb,read=lambda *a:b'changed')
    with self.assertRaises(Refused):run(nb,review=lambda *a:False)

class ActivationAckTest(unittest.TestCase):
 setUp=PriorRestoreTest.setUp
 repin=PriorRestoreTest.repin
 run_stage=PriorRestoreTest.run_stage
 def test_activation_ack_requires_distinct_site_signature_and_exact_root_receipt(self):
    manifest=b'reviewed-manifest';baseline=b'signed-baseline'
    self.q['newCodeManifestSha256']=sha(manifest);self.q['newBaselineSha256']=sha(baseline)
    root=self.run_stage();ap=envelope(self.site,PROTOCOL,self.q)
    a={'protocol':ACK_PROTOCOL,'action':'activate-recovered-profile','ticket':self.q['ticket'],'rootReceiptSha256':sha(root),'oldProfileSha256':self.q['profileSha256'],
       'newProfileSha256':self.q['newProfileSha256'],'newEvidenceSha256':self.q['newEvidenceSha256'],'newBaselineSha256':sha(baseline),
       'newCodeManifestSha256':sha(manifest),'approvedAt':NOW,'expiresAt':NOW+100,'releaseAuthority':False}
    def run(a=a,key=self.site,now=NOW):
     return verify_activation_ack(envelope(key,ACK_PROTOCOL,a),verify(self.site),root,verify(self.root),ap,now,baseline,manifest)
    self.assertEqual(run(),a)
    with self.assertRaises(Refused):run({**a,'rootReceiptSha256':H('0')})
    with self.assertRaises(Refused):run({**a,'releaseAuthority':True})
    with self.assertRaises(Refused):run(key=self.root)
    with self.assertRaises(Refused):run(now=NOW+100)
