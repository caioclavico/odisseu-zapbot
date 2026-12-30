import os,pathlib,unittest,copy
import test_prior_restore_reconciliation_v2 as fixture
from test_prior_restore_reconciliation_v2 import envelope,verify
from test_lifecycle_v2 import H,R,NOW
from test_profile_transition_v2 import pub
from test_node_successor_v2 import files,FIXTURE
from node_successor_v2 import REQUIRED
from github_node_pack_v2 import ENROLLMENT
from github_node_provenance_v2 import REPO,REPO_ID
from prior_restore_reconciliation_v2 import PROTOCOL,ACK_PROTOCOL,reenrollment_evidence,stage,signed
from prior_restore_activation_v2 import *
from plan_contract import Refused

class ActivationE2E(unittest.TestCase):
 setUp=fixture.PriorRestoreTest.setUp
 repin=fixture.PriorRestoreTest.repin
 def setup_epoch(self):
    self.home=self.j.path;self.base=self.home/'base';self.base.mkdir(mode=0o700)
    for n in EPOCH_DIRS:(self.base/n).mkdir(mode=0o700)
    self.j=Journal(self.base/'journal',os.getuid())
    self.code=self.home/'code';self.newcode=self.home/'code-next';self.config=self.home/'config';self.inbox=self.home/'inbox';self.out=self.home/'outbox'
    for d,m in ((self.code,0o755),(self.newcode,0o755),(self.config,0o755),(self.inbox,0o700),(self.out,0o755)):d.mkdir(mode=m)
    self.bk=self.root;bp,bpin=pub(self.bk);self.bpub=bp;self.bpin=bpin
    oldid=self.p['current'];oldhost={'initial':oldid,'initialStage':'ban-0245-v1','initialStatus':'BAN_READMITTED',
     'initialExporterSha256':H('a'),'other':'exact','hostCode':{'physical_topology.py':H('a')},'template':{'hashes':{'controller.py':H('b')}}}
    self.r['readmitted']['stage']='release-'+H('9')
    self.newhost={**oldhost,'initial':self.new,'initialStatus':'NODE_SUCCESSOR_READMITTED_NO_RELEASE',
     'initialStage':self.r['readmitted']['stage'],'initialExporterSha256':self.r['telemetry-complete']['exporterSha256']}
    self.oldhost=canonical(oldhost);self.newhost=canonical(self.newhost)
    self.oldevidence=b'old-evidence';self.newevidence=b'reviewed-new-evidence'
    old={'protocol':'odisseu-contabo-local-node-service-v2','capabilities':['node'],'slots':REQUIRED,'fixtureSha256':sha(FIXTURE),'evidenceSha256':sha(self.oldevidence),
      'hostProfileSha256':sha(self.oldhost),'priorLegacyReceiptSha256':H('c'),'siteSPKI':bp,'siteKeySha256':bpin,'workflowSha256':H('e'),'builderTreeSha':R('d')}
    self.oldprofile=canonical(old);oldsha=sha(self.oldprofile)
    self.p['profileSha256']=self.c['profileSha256']=oldsha
    self.failed['planSha256']=sha(canonical(self.p));f=sha(canonical(self.failed))
    for k in ('intent','readmitted','release.complete','telemetry-complete'):self.r[k]['failedReleaseSha256']=f
    self.r['intent']['planSha256']=self.failed['planSha256'];self.repin()
    self.newprofile=canonical({**old,'evidenceSha256':sha(self.newevidence),'hostProfileSha256':sha(self.newhost),'priorRestoreEvidenceSha256':self.q['recoveryEvidenceSha256'],'builderTreeSha':R('e')})
    self.data={k:v for k,v in files('0.24.4').items() if k in REQUIRED}
    oldb={'protocol':ENROLLMENT,'repository':REPO,'repositoryId':REPO_ID,'previousSourceSha':oldid['revision'],'previousVersion':oldid['version'],
      'slots':REQUIRED,'fixtureSha256':sha(FIXTURE),'baselineFileHashes':{k:sha(v) for k,v in self.data.items()},'profileSha256':oldsha}
    self.oldb=envelope(self.bk,ENROLLMENT,oldb);self.newb=envelope(self.bk,ENROLLMENT,{**oldb,'profileSha256':sha(self.newprofile)})
    self.oldm=self.make_manifest(self.code,b'old-code');self.newm=self.make_manifest(self.newcode,b'reviewed-new-code')
    self.q.update(profileSha256=oldsha,newProfileSha256=sha(self.newprofile),priorReleaseReceiptSha256=old['priorLegacyReceiptSha256'],
      failedReleaseSha256=f,planSha256=self.failed['planSha256'],candidateProofSha256=sha(canonical(self.c)),oldBaselineSha256=sha(self.oldb),
      newBaselineSha256=sha(self.newb),newCodeManifestSha256=sha(self.newm),oldBuilderTreeSha=old['builderTreeSha'],newBuilderTreeSha=R('e'))
    self.stable=H('7');self.q['newEvidenceSha256']=self.verify_reenrollment(self.q,self.new,self.stable)
    self.ap=envelope(self.site,PROTOCOL,self.q)
    with self.j.lock():
      for n,d in (('active.json',self.failed),('candidate-pipeline-active.json',self.c),('candidate-proved-'+self.c['proofTicket']+'.json',self.c),
                (self.failed['ticket']+'.json',{**self.failed,'phase':'claimed','receipts':[]})):self.j._write(n,d,True)
    self.stable=H('7')
    self.reconcile=stage(self.j,self.ap,verify(self.site),oldsha,lambda:(self.p,self.raw,self.l),lambda *a:self.stable,
      lambda p,new,s:self.verify_reenrollment(p,new,s),lambda:NOW,self.root.sign,verify(self.root))
    self.stage=self.base/('prior-recovery-stage-'+self.q['ticket']);self.stage.mkdir(mode=0o700)
    for n,b in (('owner-approval.json',self.ap),('root-receipt.json',self.reconcile),('new-profile.json',self.newprofile),('new-host-profile.json',self.newhost),
       ('new-evidence.py',self.newevidence),('new-baseline.json',self.newb),('old-manifest.json',self.oldm),('new-manifest.json',self.newm)):exclusive(self.stage/n,b)
    for n,b in (('profile.json',self.oldprofile),('host-profile.json',self.oldhost),('admitted_host_v2.py',self.oldevidence),('public-baseline.json',self.oldb)):exclusive(self.base/n,b)
    exclusive(self.config/'transport-profile.json',canonical({'protocol':'odisseu-contabo-service-v2','profileSha256':oldsha,'codeManifestSha256':sha(self.oldm)}),0o444)
    exclusive(self.base/'transactions'/'preserved-ciphertext',b'synthetic-backup')
    exclusive(self.inbox/'release-ticket.json',b'stale synthetic ticket',0o600);exclusive(self.out/'release-receipt.json',b'stale signed synthetic',0o444)
    self.ack=envelope(self.site,ACK_PROTOCOL,{'protocol':ACK_PROTOCOL,'action':'activate-recovered-profile','ticket':self.q['ticket'],
     'rootReceiptSha256':sha(self.reconcile),'oldProfileSha256':oldsha,'newProfileSha256':sha(self.newprofile),'newEvidenceSha256':self.q['newEvidenceSha256'],
     'newBaselineSha256':sha(self.newb),'newCodeManifestSha256':sha(self.newm),'approvedAt':NOW,'expiresAt':NOW+100,'releaseAuthority':False})
 def verify_reenrollment(self,p,new,s):
    digest=reenrollment_evidence(p,new,s,self.oldprofile,self.newprofile,self.oldhost,self.newhost,self.oldb,self.newb,self.newm,self.raw,
     self.bpub,self.bpin,lambda *a:True,lambda k,policy:self.data[k])
    # The independently reviewed evidence digest is pinned in owner request.
    return digest
 def make_manifest(self,path,data):
    exclusive(path/'entry_v2.py',data,0o444);m=canonical({'protocol':'odisseu-root-code-v2','files':{'entry_v2.py':sha(data)}});exclusive(path/'manifest.json',m,0o444);return m
 def execute(self,new=None):
    return activate(self.stage,self.j,base=self.base,code=self.code,config=self.config,new_code=self.newcode,inbox=self.inbox,outbox=self.out,transport_uid=os.getuid(),
     ack_raw=self.ack,verify_site=verify(self.site),verify_root=verify(self.root),sign_root=self.root.sign,
     verify_staged=lambda p,s,r:self.verify_reenrollment(p,r['current'],r['physicalEvidenceSha256'])==p['newEvidenceSha256'],
     verify_authority=lambda:self.stable,verify_new=new or (lambda s,r,a:self.stable),quiescent=lambda:True,clock=lambda:NOW,owner_uid=os.getuid())
 def test_epoch_reenrollment_e2e_preserves_failed_journal(self):
    self.setup_epoch();env=self.execute();r=signed(env,COMPLETE_PROTOCOL,verify(self.root));self.assertFalse(r['releaseAuthority'])
    self.assertEqual(list((self.base/'journal').iterdir()),[])
    old=self.stage/'old-epoch'
    self.assertEqual((old/'journal'/'active.json').read_bytes(),canonical(self.failed))
    self.assertEqual((old/'transactions'/'preserved-ciphertext').read_bytes(),b'synthetic-backup')
    self.assertFalse(list((old/'journal').glob('*-complete.json')))
    self.assertFalse(list(self.inbox.iterdir()));self.assertFalse(list(self.out.iterdir()))
    g=activated_receipt(self.base,decode(self.newprofile),sha(self.newprofile),verify(self.site),verify(self.root),os.getuid(),sha(self.newm))
    self.assertEqual(g['kind'],'root-recovered-genesis-v2');self.assertEqual(g['current'],self.new);self.assertEqual(g['rootReceiptSha256'],sha(self.reconcile))
 def test_interrupted_switch_no_completion_or_retry(self):
    self.setup_epoch()
    with self.assertRaises(Refused):self.execute(new=lambda *a:H('0'))
    self.assertTrue((self.stage/'activation.intent').exists());self.assertFalse((self.stage/'activation.complete').exists())
    self.assertEqual((self.stage/'old-epoch'/'journal'/'active.json').read_bytes(),canonical(self.failed))
    with self.assertRaises((Refused,FileNotFoundError)):self.execute()
