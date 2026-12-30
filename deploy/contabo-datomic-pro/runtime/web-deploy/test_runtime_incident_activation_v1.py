"""Actual disposable filesystem epoch switch; never root/production paths."""
import os,pathlib,unittest,tempfile
from unittest.mock import patch
import test_runtime_incident_transition_v1 as fixture
from test_prior_restore_reconciliation_v2 import envelope,verify,H
from plan_contract import canonical,decode,sha,Refused
from candidate_builder import exclusive
from prior_restore_activation_v2 import EPOCH_DIRS
from independent_epoch_journal_v1 import new_epoch,open_epoch
from phase_journal import Journal
import runtime_incident_transition_v1 as v
from runtime_incident_activation_v1 import activate

class PairedActivation(fixture.Incident):
 def setUp(self):
    super().setUp();self.home=self.j.path;uid=os.getuid();self.base=self.home/'normal';self.ibase=self.home/'independent'
    for p in (self.base,self.ibase):p.mkdir(mode=0o700)
    for n in EPOCH_DIRS:(self.base/n).mkdir(mode=0o700)
    self.j=Journal(self.base/'journal',uid)
    self.code=self.home/'code';self.newcode=self.home/'code-next';self.icode=self.home/'icode';self.newicode=self.home/'icode-next';self.cfg=self.home/'cfg';self.icfg=self.home/'icfg';self.inbox=self.home/'in';self.out=self.home/'out';self.ii=self.home/'ii';self.io=self.home/'io'
    for p,m in ((self.code,0o755),(self.newcode,0o755),(self.icode,0o755),(self.newicode,0o755),(self.cfg,0o755),(self.icfg,0o755),(self.inbox,0o700),(self.out,0o755),(self.ii,0o700),(self.io,0o755)):p.mkdir(mode=m)
    def bundle(path,proto,name,b):
        exclusive(path/name,b,0o444);m=canonical({'protocol':proto,'files':{name:sha(b)}});exclusive(path/'manifest.json',m,0o444);return m
    self.om=bundle(self.code,'odisseu-root-code-v2','entry_v2.py',b'old normal');self.nm=bundle(self.newcode,'odisseu-root-code-v2','entry_v2.py',b'new normal');self.im=bundle(self.icode,'odisseu-independent-recovery-code-v1','independent_recovery_entry_v1.py',b'old independent');self.ni=bundle(self.newicode,'odisseu-independent-recovery-code-v1','independent_recovery_entry_v1.py',b'new independent')
    old=canonical({'fixture':'old profile'});self.oldsha=sha(old);self.e['oldProfileSha256']=self.oldsha;self.eraw=envelope(self.root,'odisseu-contabo-runtime-incident-v1-evidence',self.e);self.esh=sha(self.eraw);self.req.update(oldProfileSha256=self.oldsha,incidentEvidenceSha256=self.esh,oldNormalCodeManifestSha256=sha(self.om),newNormalCodeManifestSha256=sha(self.nm),oldIndependentCodeManifestSha256=sha(self.im),newIndependentCodeManifestSha256=sha(self.ni));self.p.update(self.req);self.raw=envelope(self.site,v.PROTOCOL,self.p)
    self.np=canonical({'fixture':'new profile','recoveryProtocol':'runtime-incident-v1'});self.nb=b'new baseline';self.nhc=b'new host';self.ev=b'new evidence';self.stable=H('7')
    self.ij=new_epoch(self.ibase,self.oldsha,self.e['parentRootReceiptSha256'],sha(self.im),uid=uid)
    for n,b in (('profile.json',old),('host-profile.json',b'original host'),('admitted_host_v2.py',b'original evidence'),('public-baseline.json',b'old baseline'),('prior-recovery.json',b'original prior signed fixture')):exclusive(self.base/n,b)
    exclusive(self.base/'transactions'/'old-receipt',b'old immutable transaction history')
    exclusive(self.cfg/'transport-profile.json',canonical({'protocol':'odisseu-contabo-service-v2','profileSha256':self.oldsha,'codeManifestSha256':sha(self.om)}),0o444)
    self.ie={'profileSha256':self.oldsha,'codeManifestSha256':sha(self.im),'parentRootReceiptSha256':self.e['parentRootReceiptSha256'],'normalCodeManifestSha256':sha(self.om),'normalRootSPKI':'fixture','normalRootPin':H('3'),'siteSPKI':__import__('repeated_recovery_entry_v3').pub(self.independent)[0],'sitePin':__import__('repeated_recovery_entry_v3').pub(self.independent)[1],'mode':'full-recovery','protocol':'odisseu-contabo-independent-recovery-enrollment-v1'}
    exclusive(self.ibase/'enrollment.json',canonical(self.ie));exclusive(self.icfg/'transport-profile.json',canonical({'protocol':'odisseu-contabo-independent-recovery-service-v1','profileSha256':self.oldsha,'codeManifestSha256':sha(self.im),'mode':'full-recovery'}),0o444)
    self.staged=self.base/('prior-recovery-stage-'+self.p['ticket']);self.staged.mkdir(mode=0o700)
    from runtime_incident_execution_v1 import execute
    from dataclasses import replace
    a=replace(self.adapter(),final_evidence=lambda *args:{'current':self.final,'checkpoint':self.newcp,'newProfileSha256':sha(self.np),'newBaselineSha256':sha(self.nb),'newEvidenceSha256':H('6'),'physicalEvidenceSha256':self.stable,'ready':True,'writerOpen':True,'sourceRetired':True,'releaseAuthority':False})
    self.rr=execute(self.j,a,self.raw,verify(self.site),self.e,self.esh,lambda:150,self.root.sign,verify(self.root));r=v.root_receipt(self.rr,verify(self.root),self.raw,verify(self.site),self.e,self.esh)
    for n,b in (('owner-approval.json',self.raw),('root-receipt.json',self.rr),('new-profile.json',self.np),('new-host-profile.json',self.nhc),('new-evidence.py',self.ev),('new-baseline.json',self.nb),('old-manifest.json',self.om),('new-manifest.json',self.nm),('incident-evidence.json',self.eraw)):exclusive(self.staged/n,b)
    pins={k:r[k] for k in v.PINS-{'rootReceiptSha256'}};pins['rootReceiptSha256']=sha(self.rr);self.ack=envelope(self.site,v.ACK,{**pins,'protocol':v.ACK,'action':'activate-incident-epoch','approvedAt':200,'expiresAt':400})
 def invoke(self,new=None):
    uid=os.getuid();return activate(self.staged,self.j,self.ij,base=self.base,code=self.code,config=self.cfg,new_code=self.newcode,inbox=self.inbox,outbox=self.out,transport_uid=uid,ibase=self.ibase,icode=self.icode,iconfig=self.icfg,new_icode=self.newicode,ii=self.ii,io=self.io,independent_uid=uid,ack_raw=self.ack,verify_site=verify(self.site),verify_root=verify(self.root),sign_root=self.root.sign,verify_current=lambda:self.stable,verify_staged=lambda *a:True,verify_new=new or (lambda *a:self.stable),quiet=lambda:True,key_digest=lambda:self.req['unchangedKeysSha256'],clock=lambda:250,uid=uid)
 def test_paired_archive_and_exact_new_epoch(self):
    c=self.invoke();body=v.completion(c,verify(self.root),self.ack,verify(self.site),self.rr,self.raw,self.e,self.esh);self.assertFalse(body['releaseAuthority']);self.assertEqual((self.staged/'old-epoch'/'transactions'/'old-receipt').read_bytes(),b'old immutable transaction history');self.assertEqual((self.staged/'old-independent'/'code'/'manifest.json').read_bytes(),self.im);self.assertEqual((self.base/'profile.json').read_bytes(),self.np);self.assertEqual((self.ibase/'enrollment.json').stat().st_mode&0o777,0o400);new=decode((self.ibase/'enrollment.json').read_bytes());self.assertEqual(new['sitePin'],self.ie['sitePin']);self.assertEqual(new['normalRootPin'],self.ie['normalRootPin']);self.assertEqual(new['codeManifestSha256'],sha(self.ni));self.assertEqual(new['parentRootReceiptSha256'],sha(self.rr));open_epoch(self.ibase,sha(self.np),sha(self.rr),sha(self.ni),uid=os.getuid(),previous=self.oldsha,activation=sha(c));self.assertTrue(self.ij.path.exists());self.assertFalse((self.base/'journal'/'active.json').exists())
 def test_service_gate_requires_timely_durable_resume(self):
    from runtime_incident_resume_guard_v1 import require_resumed
    from recovery_bootstrap_installer_v4 import UNIT_NAMES
    from prior_restore_host_v2 import TIMERS
    c=self.invoke();body=v.completion(c,verify(self.root),self.ack,verify(self.site),self.rr,self.raw,self.e,self.esh);ind=decode((self.ibase/'enrollment.json').read_bytes());profile=decode(self.np);uid=os.getuid()
    with self.assertRaises(FileNotFoundError):require_resumed(self.base,profile,verify(self.site),verify(self.root),ind,uid)
    pins={k:body[k] for k in v.PINS};permission=envelope(self.independent,v.RESUME,{**pins,'protocol':v.RESUME,'action':'resume-incident-epoch','approvalSha256':sha(self.raw),'ackSha256':sha(self.ack),'activationCompleteSha256':sha(c),'approvedAt':260,'expiresAt':500})
    exclusive(self.staged/'site-resume.json',permission);exclusive(self.staged/'resume.intent',canonical({'permissionSha256':sha(permission),'claimedAt':270,'releaseAuthority':False}))
    with self.assertRaises(FileNotFoundError):require_resumed(self.base,profile,verify(self.site),verify(self.root),ind,uid)
    exclusive(self.staged/'resume.complete',canonical({'permissionSha256':sha(permission),'timers':list((*TIMERS,*[x for x in UNIT_NAMES if x.endswith('.timer')])),'releaseAuthority':False}));self.assertTrue(require_resumed(self.base,profile,verify(self.site),verify(self.root),ind,uid))
 def test_interrupted_pair_switch_no_completion(self):
    with self.assertRaises(Refused):self.invoke(lambda *a:H('0'))
    self.assertTrue((self.staged/'activation.intent').exists());self.assertFalse((self.staged/'activation.complete').exists());self.assertTrue((self.staged/'old-independent'/'code'/'manifest.json').exists());self.assertTrue((self.staged/'old-epoch'/'transactions'/'old-receipt').exists())
 # Do not inherit protocol test methods that use the fixture after the stage
 # has already been durably claimed.
 test_authentic_two_decision_chain=None
 test_partial_operation_preserved_and_no_repeat=None
 test_wrong_evidence_digest_or_source_never_claims=None
 test_same_boot_and_cold_disjoint=None
 test_archive_legacy_exact_receipts=None
