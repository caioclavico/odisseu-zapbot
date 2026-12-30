import unittest,tempfile,pathlib,os
from test_independent_recovery_v1 import IndependentRecovery
from test_independent_restore_v1 import RestoreFixture
from test_independent_recovery_reconcile_v1 import ReconcileFixture
from test_prior_restore_reconciliation_v2 import envelope,verify,H,NOW
from plan_contract import canonical,decode,sha,Refused
import independent_recovery_v1 as core
from independent_recovery_unclaimed_v1 import receipt,pending_unclaimed
from independent_recovery_transport_v1 import cycle as transport
from independent_recovery_machine_v1 import envelope as machine,parse
from candidate_builder import exclusive
class OrdinaryExpiry(unittest.TestCase):
 def check(self,j,normal,en,p,site,root,observe=None,normal_unclaimed=None,resume=None):
    raw=envelope(site,p['protocol'],p);clock=lambda:p['expiresAt']+1
    self.assertTrue(pending_unclaimed(j,raw,clock))
    result=receipt(j,normal,en,raw,verify(site),verify(root),verify(site),verify(root),observe or (lambda *a:self.fail('unexpected physical')),resume,clock,normal_unclaimed or (lambda *a:self.fail('unexpected normal root')))
    self.assertFalse(result['releaseAuthority']);self.assertEqual(result['ownerEnvelopeSha256'],sha(raw));self.assertEqual(result['observedAt'],p['expiresAt']+1)
    self.assertEqual(receipt(j,normal,en,raw,verify(site),verify(root),verify(site),verify(root),lambda *a:self.fail('no repeat'),None,clock,lambda *a:self.fail('no repeat')),result)
    return raw,result
 def test_expired_diagnosis_fresh_ticket_and_claim_refusal(self):
    x=IndependentRecovery();x.setUp();self.addCleanup(x.doCleanups);p={**x.p,'expiresAt':NOW+1}
    raw,d=self.check(x.j,x.x.j,x.en,p,x.x.site,x.x.root,observe=lambda *a:x.obs);self.assertEqual(d['phase'],'diagnose')
    fresh={**p,'ticket':'a'*48,'approvedAt':NOW+2,'expiresAt':NOW+100};res=x.run_diagnosis(fresh,clock=lambda:NOW+2)
    self.assertEqual(core.signed(res,core.ROOT_PROTOCOL,verify(x.x.root))['state'],'diagnosed-no-release')
    fraw=envelope(x.x.site,core.PROTOCOL,fresh);self.assertFalse(pending_unclaimed(x.j,fraw,lambda:NOW+200))
    with self.assertRaises(Refused):receipt(x.j,x.x.j,x.en,fraw,verify(x.x.site),verify(x.x.root),verify(x.x.site),verify(x.x.root),lambda *a:x.obs,None,lambda:NOW+200,lambda *a:None)
 def test_expired_restore_requires_exact_frozen_diagnosis_and_no_claim(self):
    f=RestoreFixture();f.setUp();self.addCleanup(f.doCleanups);x=f.x;p={**f.p,'expiresAt':NOW+1}
    raw,d=self.check(x.j,x.x.j,x.en,p,x.x.site,x.x.root,observe=lambda *a:x.obs);self.assertEqual(d['phase'],'restore-prior');self.assertFalse(f.calls)
    renewed={**p,'ticket':'6'*48,'approvedAt':NOW+2,'expiresAt':NOW+100};r=core.signed(f.run_restore(renewed,clock=lambda:NOW+2),core.ROOT_PROTOCOL,verify(x.x.root));self.assertEqual(r['state'],'prior-restored-no-release')
 def test_expired_v3_review_ack_and_resume_no_claim(self):
    from repeated_recovery_v3 import PROTOCOL,ROOT_PROTOCOL,ACK_PROTOCOL,ROOT_FIELDS,REQUEST
    from independent_recovery_reconcile_v1 import phase,RESUME_PROTOCOL
    f=ReconcileFixture();f.setUp();self.addCleanup(f.doCleanups);f.review();x=f.x.x;en=x.en
    p={**f.req,'protocol':PROTOCOL,'action':'reconcile-prior-restored','ticket':'7'*48,'approvedAt':NOW,'expiresAt':NOW+1}
    _,d=self.check(f.j,x.x.j,en,p,f.site,f.root,normal_unclaimed=lambda q,raw,phase:H('7'));self.assertEqual(d['phase'],'review');self.assertEqual(d['reviewRequestSha256'],f.review_sha)
    new={**p,'ticket':'a'*48,'approvedAt':NOW+2,'expiresAt':NOW+100};ap=envelope(f.site,PROTOCOL,new)
    rr={k:new[k] for k in ROOT_FIELDS&REQUEST};rr.update(protocol=ROOT_PROTOCOL,kind='root-failed-release-prior-restored-no-release-v3',ticket=new['ticket'],claimedAt=NOW+2,approvalSha256=sha(ap),oldProfileSha256=new['profileSha256'],physicalEvidenceSha256=H('b'),current=f.x.current);root=envelope(f.root,ROOT_PROTOCOL,rr)
    def call(raw,at,stage,activate):return phase(f.j,raw,verify(f.site),verify(f.root),restore_ticket=f.p['ticket'],review_sha=f.review_sha,profile_sha=f.p['profileSha256'],manifest_sha=f.p['codeManifestSha256'],clock=lambda:at,stage_call=stage,activate_call=activate)
    call(ap,NOW+2,lambda *a:{'rootReceiptEnvelope':root.decode(),'newBaselineEnvelope':f.baseline},lambda *a:self.fail('no activation'))
    ack={k:new[k] for k in ('ticket','parentRootReceiptSha256','newProfileSha256','newEvidenceSha256','newBaselineSha256','newCodeManifestSha256','releaseAuthority')};ack.update(protocol=ACK_PROTOCOL,action='activate-recovered-profile',oldProfileSha256=new['profileSha256'],rootReceiptSha256=sha(root),approvedAt=NOW+2,expiresAt=NOW+3)
    _,d=self.check(f.j,x.x.j,en,ack,f.site,f.root,normal_unclaimed=lambda q,raw,phase:H('8'));self.assertEqual(d['phase'],'activate');self.assertEqual(d['rootReceiptSha256'],sha(root))
    from repeated_recovery_v3 import COMPLETE_PROTOCOL
    ack.update(approvedAt=NOW+4,expiresAt=NOW+100);ack_raw=envelope(f.site,ACK_PROTOCOL,ack)
    cc={k:new[k] for k in ('ticket','newProfileSha256','newCodeManifestSha256','parentRootReceiptSha256','newBaselineSha256','releaseAuthority')};cc.update(protocol=COMPLETE_PROTOCOL,kind='root-prior-recovery-activated-no-release-v3',rootReceiptSha256=sha(root),ackSha256=sha(ack_raw),oldProfileSha256=new['profileSha256'],parentActivationCompleteSha256=new['parentActivationCompleteSha256'],oldEpochArchiveSha256=H('c'),claimedAt=NOW+4);complete=envelope(f.root,COMPLETE_PROTOCOL,cc)
    call(ack_raw,NOW+4,lambda *a:self.fail('no restage'),lambda *a:{'completionEnvelope':complete.decode()})
    r={'protocol':RESUME_PROTOCOL,'action':'resume-executor','ticket':'8'*48,'v3Ticket':new['ticket'],'restoreTicket':f.p['ticket'],'reviewRequestSha256':f.review_sha,'rootReceiptSha256':sha(root),'activationCompleteSha256':sha(complete),'ackSha256':sha(ack_raw),'oldProfileSha256':f.p['profileSha256'],'newProfileSha256':f.req['newProfileSha256'],'codeManifestSha256':f.p['codeManifestSha256'],'normalCodeManifestSha256':f.req['newCodeManifestSha256'],'newBaselineSha256':f.req['newBaselineSha256'],'newBuilderTreeSha':f.req['newBuilderTreeSha'],'approvedAt':NOW+4,'expiresAt':NOW+5,'releaseAuthority':False}
    class Resume:
        def verify_current(self,*a):return True
    _,d=self.check(f.j,x.x.j,en,r,f.site,f.root,resume=Resume());self.assertEqual(d['phase'],'resume');self.assertEqual(d['activationCompleteSha256'],sha(complete))
 def test_transport_exact_no_claim_ack_never_erases_new_same_ticket(self):
    x=IndependentRecovery();x.setUp();self.addCleanup(x.doCleanups);p={**x.p,'expiresAt':NOW+1};raw,d=self.check(x.j,x.x.j,x.en,p,x.x.site,x.x.root,observe=lambda *a:x.obs)
    with tempfile.TemporaryDirectory() as td:
        h=pathlib.Path(td).resolve();i=h/'in';o=h/'out';i.mkdir(mode=0o700);o.mkdir(mode=0o755);uid=os.getuid();f=i/(p['ticket']+'.json');exclusive(f,raw,0o600)
        e=machine('recovery-unclaimed',d,x.x.root,NOW+2);exclusive(o/'recovery-unclaimed.json',e,0o444)
        def http(route,b,token):
            if route=='recovery-unclaimed':return 200,{'state':'recovery-unclaimed-recorded','ticket':p['ticket'],'phase':'diagnose','ownerEnvelopeSha256':sha(raw),'releaseAuthority':False}
            if route=='poll':return 200,{'state':'recovery-poll','envelope':None}
            return 200,{'state':'heartbeat-recorded'}
        transport(x.x.site,'a'*43,x.en.profile_sha,x.en.manifest_sha,o,i,clock=lambda:NOW+2,http=http,uid=uid,root_uid=uid)
        self.assertFalse(f.exists());fresh=envelope(x.x.site,core.PROTOCOL,{**p,'approvedAt':NOW+2,'expiresAt':NOW+60});exclusive(f,fresh,0o600)
        transport(x.x.site,'a'*43,x.en.profile_sha,x.en.manifest_sha,o,i,clock=lambda:NOW+2,http=http,uid=uid,root_uid=uid)
        self.assertEqual(f.read_bytes(),fresh)

 def test_v4_normal_predecessor_expired_review_rejects_legacy_domain(self):
    from test_normal_prior_restore_v4 import NormalPriorRecovery
    from phase_journal import Journal
    from independent_recovery_v1 import Enrollment
    from normal_prior_restore_v4 import PROTOCOL,REQUEST
    from repeated_recovery_v3 import PROTOCOL as V3
    f=NormalPriorRecovery();f.setUp();self.addCleanup(f.doCleanups);x=f.x;p={**f.q,'expiresAt':NOW+1};manifest=H('7')
    en=Enrollment(p['profileSha256'],p['parentRootReceiptSha256'],manifest,p['normalLineageSha256'],p['normalPriorReleaseReceiptSha256'])
    with tempfile.TemporaryDirectory() as td:
        d=pathlib.Path(td).resolve();j=Journal(d,os.getuid());req={k:p[k] for k in REQUEST};q=sha(canonical(req))
        with j.lock():j._write('review-'+'a'*48+'-complete.json',{'profileSha256':p['profileSha256'],'reviewRequest':canonical(req).decode(),'reviewRequestSha256':q},True)
        raw,result=self.check(j,x.j,en,p,x.key,x.key,normal_unclaimed=lambda q,raw,phase:H('1'));self.assertEqual(result['phase'],'review');self.assertEqual(result['reviewRequestSha256'],q)
        bad=envelope(x.key,V3,{**p,'protocol':V3});self.assertTrue(pending_unclaimed(j,bad,lambda:NOW+2))
        with self.assertRaises(Refused):receipt(j,x.j,en,bad,verify(x.key),verify(x.key),verify(x.key),verify(x.key),lambda *a:None,None,lambda:NOW+2,lambda *a:H('1'))
