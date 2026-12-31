"""Disposable actual paired epoch filesystem switch, not physical containers."""
import os,pathlib,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_coherent_frozen_transition_v2 import SignedPhase
from test_prior_restore_reconciliation_v2 import envelope,verify,H
from plan_contract import canonical,decode,sha,Refused
from candidate_builder import exclusive
from prior_restore_activation_v2 import EPOCH_DIRS
from independent_epoch_journal_v1 import new_epoch,open_epoch
from phase_journal import Journal
from coherent_frozen_activation_v2 import activate
from coherent_frozen_transition_v2 import *
from coherent_frozen_host_upgrade_v2 import EVIDENCE,PROTOCOL
class CoherentEpoch(SignedPhase):
 def setUp(self):
    super().setUp();self.home=self.root;uid=os.getuid();self.base=self.home/'normal';self.ibase=self.home/'indep'
    for p in (self.base,self.ibase):p.mkdir(mode=0o700)
    for d in EPOCH_DIRS:(self.base/d).mkdir(mode=0o700)
    self.j=Journal(self.base/'journal',uid)
    self.code=self.home/'normalcode';self.newcode=self.home/'normalnext';self.icode=self.home/'indepcode';self.newicode=self.home/'indepnext';self.cfg=self.home/'cfg';self.icfg=self.home/'icfg';self.inbox=self.home/'in';self.out=self.home/'out';self.ii=self.home/'ii';self.io=self.home/'io'
    for p,m in ((self.code,0o755),(self.newcode,0o755),(self.icode,0o755),(self.newicode,0o755),(self.cfg,0o755),(self.icfg,0o755),(self.inbox,0o700),(self.out,0o755),(self.ii,0o700),(self.io,0o755)):p.mkdir(mode=m)
    def bundle(path,proto,name,data):
        exclusive(path/name,data,0o444);m=canonical({'protocol':proto,'files':{name:sha(data)}});exclusive(path/'manifest.json',m,0o444);return m
    self.om=bundle(self.code,'odisseu-root-code-v2','entry_v2.py',b'old normal');self.nm=bundle(self.newcode,'odisseu-root-code-v2','entry_v2.py',b'new normal');self.im=bundle(self.icode,'odisseu-independent-recovery-code-v1','independent_recovery_entry_v1.py',b'old independent');self.ni=bundle(self.newicode,'odisseu-independent-recovery-code-v1','independent_recovery_entry_v1.py',b'new independent')
    old=canonical({'profile':'old'});self.oldsha=sha(old);self.ev.update(profileSha256=self.oldsha,independentCodeManifestSha256=sha(self.im));self.e=envelope(self.signer,EVIDENCE,self.ev)
    self.req.update(profileSha256=self.oldsha,independentCodeManifestSha256=sha(self.im),newIndependentCodeManifestSha256=sha(self.ni),oldNormalCodeManifestSha256=sha(self.om),newNormalCodeManifestSha256=sha(self.nm),frozenEvidenceSha256=sha(self.e),oldBaselineSha256=sha(b'oldbaseline'));self.owner=envelope(self.site,PROTOCOL,self.req)
    self.np=canonical({'fixture':'newprofile'});self.nb=b'newbaseline';nh=b'newhostprofile';ev=b'newevidence'
    self.prep.update({k:self.req[k] for k in self.req if k in self.prep and k not in ('protocol','kind')});self.prep.update(oldProfileSha256=self.oldsha,approvalSha256=sha(self.owner),newProfileSha256=sha(self.np),newBaselineSha256=sha(self.nb),newHostProfileSha256=sha(nh),newEvidenceCodeSha256=sha(ev));self.prepraw=envelope(self.signer,PREPARED,self.prep)
    self.sp.update(preparedReceiptSha256=sha(self.prepraw),oldProfileSha256=self.oldsha,newProfileSha256=sha(self.np));self.sraw=envelope(self.site,START,self.sp)
    self.r={**self.prep,'protocol':READY,'kind':'root-coherent-prior-ready-no-candidate','preparedReceiptSha256':sha(self.prepraw),'startApprovalSha256':sha(self.sraw),'startClaimedAt':152,'readyEvidenceSha256':H('4'),'physicalEvidenceSha256':H('5'),'ready':True,'writerOpen':True,'sourceRetired':True,'telemetryReady':True};self.rraw=envelope(self.signer,READY,self.r)
    self.ack=envelope(self.site,ACK,{**pins(self.r),'protocol':ACK,'action':'activate-coherent-prior-epoch','readyReceiptSha256':sha(self.rraw),'approvedAt':153,'expiresAt':500})
    self.ij=new_epoch(self.ibase,self.oldsha,self.ev['parentRootReceiptSha256'],sha(self.im),uid=uid)
    for n,b in (('profile.json',old),('host-profile.json',b'oldhost'),('admitted_host_v2.py',b'old evidence'),('public-baseline.json',b'oldbaseline'),('prior-recovery.json',b'old prior recovery')):exclusive(self.base/n,b)
    exclusive(self.base/'transactions'/'old-receipt',b'preserved original failed transaction')
    exclusive(self.cfg/'transport-profile.json',canonical({'protocol':'odisseu-contabo-service-v2','profileSha256':self.oldsha,'codeManifestSha256':sha(self.om)}),0o444)
    self.independent=Ed25519PrivateKey.generate();from repeated_recovery_entry_v3 import pub
    self.ie={'profileSha256':self.oldsha,'codeManifestSha256':sha(self.im),'parentRootReceiptSha256':self.ev['parentRootReceiptSha256'],'normalCodeManifestSha256':sha(self.om),'normalRootSPKI':'fixture','normalRootPin':H('3'),'siteSPKI':pub(self.independent)[0],'sitePin':pub(self.independent)[1],'mode':'full-recovery','protocol':'odisseu-contabo-independent-recovery-enrollment-v1'}
    exclusive(self.ibase/'enrollment.json',canonical(self.ie));exclusive(self.icfg/'transport-profile.json',canonical({'protocol':'odisseu-contabo-independent-recovery-service-v1','profileSha256':self.oldsha,'codeManifestSha256':sha(self.im),'mode':'full-recovery'}),0o444)
    self.staged=self.base/('prior-recovery-stage-'+self.ticket);self.staged.mkdir(mode=0o700)
    for n,b in (('owner-approval.json',self.owner),('root-receipt.json',self.rraw),('new-profile.json',self.np),('new-host-profile.json',nh),('new-evidence.py',ev),('new-baseline.json',self.nb),('old-manifest.json',self.om),('new-manifest.json',self.nm),('frozen-evidence.json',self.e),('review.json',canonical(self.review)),('prepared-receipt.json',self.prepraw),('start-approval.json',self.sraw)):exclusive(self.staged/n,b)
    with self.j.lock():
        self.j._write('active.json',self.failed,True);self.j._write('candidate-pipeline-active.json',self.candidate,True);self.j._write('coherent-frozen-'+self.ticket+'-ready.json',{'envelope':self.rraw.decode(),'envelopeSha256':sha(self.rraw),'releaseAuthority':False},True)
 def invoke_epoch(self,new=None):
    uid=os.getuid();return activate(self.staged,self.j,self.ij,base=self.base,code=self.code,config=self.cfg,new_code=self.newcode,inbox=self.inbox,outbox=self.out,transport_uid=uid,ibase=self.ibase,icode=self.icode,iconfig=self.icfg,new_icode=self.newicode,ii=self.ii,io=self.io,independent_uid=uid,ack_raw=self.ack,verify_site=verify(self.site),verify_root=verify(self.signer),sign_root=self.signer.sign,verify_current=lambda:self.r['physicalEvidenceSha256'],verify_staged=lambda *args:True,verify_new=new or (lambda *args:self.r['physicalEvidenceSha256']),quiet=lambda:True,key_digest=lambda:self.req['unchangedKeysSha256'],clock=lambda:155,uid=uid)
 def test_actual_paired_archive_preserves_failed_candidate_and_resume_guard(self):
    c=self.invoke_epoch();body=completion(c,verify(self.signer),self.ack,verify(self.site),self.rraw,self.r);self.assertFalse(body['releaseAuthority'])
    arc=self.staged/'old-epoch';self.assertEqual(decode((arc/'journal'/'active.json').read_bytes()),self.failed);self.assertEqual(decode((arc/'journal'/'candidate-pipeline-active.json').read_bytes()),self.candidate);self.assertFalse((self.base/'journal'/'active.json').exists());self.assertEqual((arc/'transactions'/'old-receipt').read_bytes(),b'preserved original failed transaction')
    ind=decode((self.ibase/'enrollment.json').read_bytes());self.assertEqual(ind['sitePin'],self.ie['sitePin']);self.assertEqual(ind['parentRootReceiptSha256'],sha(self.rraw));open_epoch(self.ibase,sha(self.np),sha(self.rraw),sha(self.ni),uid=os.getuid(),previous=self.oldsha,activation=sha(c))
    from coherent_frozen_resume_guard_v2 import require_resumed
    from prior_restore_host_v2 import TIMERS
    from recovery_bootstrap_installer_v4 import UNIT_NAMES
    with self.assertRaises(FileNotFoundError):require_resumed(self.base,decode(self.np),verify(self.site),verify(self.signer),ind,os.getuid())
    permission=envelope(self.independent,RESUME,{**pins(self.r),'protocol':RESUME,'action':'resume-coherent-prior-epoch','readyReceiptSha256':sha(self.rraw),'activationCompleteSha256':sha(c),'approvedAt':156,'expiresAt':300})
    exclusive(self.staged/'site-resume.json',permission);exclusive(self.staged/'resume.intent',canonical({'permissionSha256':sha(permission),'claimedAt':157,'releaseAuthority':False}))
    with self.assertRaises(FileNotFoundError):require_resumed(self.base,decode(self.np),verify(self.site),verify(self.signer),ind,os.getuid())
    exclusive(self.staged/'resume.complete',canonical({'permissionSha256':sha(permission),'timers':list((*TIMERS,*[n for n in UNIT_NAMES if n.endswith('.timer')])),'releaseAuthority':False}))
    self.assertTrue(require_resumed(self.base,decode(self.np),verify(self.site),verify(self.signer),ind,os.getuid()))
 def test_interrupted_activation_preserves_archive_no_completion(self):
    with self.assertRaises(Refused):self.invoke_epoch(lambda *args:H('0'))
    self.assertTrue((self.staged/'activation.intent').exists());self.assertFalse((self.staged/'activation.complete').exists());self.assertEqual(decode((self.staged/'old-epoch'/'journal'/'active.json').read_bytes()),self.failed)
 test_complete_separate_owner_decisions=None
 test_wrong_claim_or_release_and_expired_rejected=None
