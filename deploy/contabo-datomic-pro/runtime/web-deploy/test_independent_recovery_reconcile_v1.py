import unittest
from test_independent_restore_v1 import RestoreFixture
from test_prior_restore_reconciliation_v2 import envelope,verify,H,R,NOW
from plan_contract import canonical,sha,Refused
from repeated_recovery_v3 import PROTOCOL,ROOT_PROTOCOL,ACK_PROTOCOL,COMPLETE_PROTOCOL,REQUEST,ROOT_FIELDS
from independent_recovery_reconcile_v1 import review_ready,phase

class ReconcileFixture(unittest.TestCase):
 def setUp(self):
    x=RestoreFixture();x.setUp();self.x=x;self.addCleanup(x.doCleanups)
    self.restore=x.run_restore();self.p=x.p
    self.normal_manifest=H('3');self.builder=R('1');self.source=R('2');self.parent_activation=H('4')
    self.baseline='synthetic-signed-baseline'
    self.req={k:self.p[k] for k in ('profileSha256','parentRootReceiptSha256','failedReleaseTicket','failedReleaseSha256','failedSourceSha','planSha256','candidateProofSha256','releaseAuthority')}
    self.req.update(parentActivationCompleteSha256=self.parent_activation,recoveryEvidenceSha256=H('7'),newEvidenceSha256=H('5'),oldBaselineSha256=H('6'),newBaselineSha256=sha(self.baseline.encode()),oldBuilderTreeSha=self.builder,newBuilderTreeSha=self.builder,newProfileSha256=H('a'),newCodeManifestSha256=self.normal_manifest,reviewedSourceSha=self.source)
    self.review_sha=sha(canonical(self.req));self.calls=[]
    self.j=x.x.j;self.root=x.x.x.root;self.site=x.x.x.site
 def review(self,callback=None):
    return review_ready(self.j,self.p['ticket'],sha(self.restore),verify(self.root),profile_sha=self.p['profileSha256'],manifest_sha=self.p['codeManifestSha256'],normal_manifest_sha=self.normal_manifest,normal_builder=self.builder,normal_source=self.source,parent_activation=self.parent_activation,review=callback or (lambda s:{'reviewRequest':canonical(self.req).decode(),'reviewRequestSha256':self.review_sha,'newBaselineEnvelope':self.baseline,'releaseAuthority':False}))
 def test_review_stage_activate_and_exact_resend(self):
    self.review();self.assertEqual(self.review(lambda s:self.fail('must not retry'))['reviewRequestSha256'],self.review_sha)
    a={**self.req,'protocol':PROTOCOL,'action':'reconcile-prior-restored','ticket':'7'*48,'approvedAt':NOW,'expiresAt':NOW+100}
    ap=envelope(self.site,PROTOCOL,a)
    r={k:a[k] for k in ROOT_FIELDS&REQUEST}
    r.update(protocol=ROOT_PROTOCOL,kind='root-failed-release-prior-restored-no-release-v3',ticket=a['ticket'],claimedAt=NOW,approvalSha256=sha(ap),oldProfileSha256=a['profileSha256'],physicalEvidenceSha256=H('b'),current=self.x.current);root=envelope(self.root,ROOT_PROTOCOL,r)
    def stage(req,ticket,env):
       self.calls.append('stage');return {'rootReceiptEnvelope':root.decode(),'newBaselineEnvelope':self.baseline}
    def activate(req,ticket,env):
       self.calls.append('activate')
       q={k:a[k] for k in ('ticket','newProfileSha256','newCodeManifestSha256','parentRootReceiptSha256','newBaselineSha256','releaseAuthority')}
       q.update(protocol=COMPLETE_PROTOCOL,kind='root-prior-recovery-activated-no-release-v3',rootReceiptSha256=sha(root),ackSha256=sha(env),oldProfileSha256=a['profileSha256'],parentActivationCompleteSha256=a['parentActivationCompleteSha256'],oldEpochArchiveSha256=H('c'),claimedAt=NOW)
       return {'completionEnvelope':envelope(self.root,COMPLETE_PROTOCOL,q).decode()}
    def run(raw):return phase(self.j,raw,verify(self.site),verify(self.root),restore_ticket=self.p['ticket'],review_sha=self.review_sha,profile_sha=self.p['profileSha256'],manifest_sha=self.p['codeManifestSha256'],clock=lambda:NOW,stage_call=stage,activate_call=activate)
    st=run(ap);self.assertEqual(st['kind'],'recovery-root-v3-stage-v1');self.assertEqual(run(ap),st);self.assertEqual(self.calls,['stage'])
    ack={k:a[k] for k in ('ticket','parentRootReceiptSha256','newProfileSha256','newEvidenceSha256','newBaselineSha256','newCodeManifestSha256','releaseAuthority')}
    ack.update(protocol=ACK_PROTOCOL,action='activate-recovered-profile',oldProfileSha256=a['profileSha256'],rootReceiptSha256=sha(root),approvedAt=NOW,expiresAt=NOW+100)
    ack_raw=envelope(self.site,ACK_PROTOCOL,ack);done=run(ack_raw);self.stage_data=st;self.complete_data=done;self.owner_ack=ack_raw;self.assertEqual(done['kind'],'recovery-root-v3-complete-v1');self.assertEqual(self.calls,['stage','activate'])
 def test_new_normal_code_refused(self):
    self.req['newCodeManifestSha256']=H('0');self.review_sha=sha(canonical(self.req))
    with self.assertRaisesRegex(Refused,'recovery-review-no-code-change'):self.review()

 def test_resume_explicit_and_exact_new_profile(self):
    from independent_recovery_reconcile_v1 import resume,RESUME_PROTOCOL
    self.test_review_stage_activate_and_exact_resend()
    ticket='8'*48;root=self.stage_data['rootReceiptEnvelope'].encode();comp=self.complete_data['completionEnvelope'].encode()
    p={'protocol':RESUME_PROTOCOL,'action':'resume-executor','ticket':ticket,'v3Ticket':'7'*48,'restoreTicket':self.p['ticket'],'reviewRequestSha256':self.review_sha,'rootReceiptSha256':sha(root),'activationCompleteSha256':sha(comp),'ackSha256':sha(self.owner_ack),'oldProfileSha256':self.p['profileSha256'],'newProfileSha256':self.req['newProfileSha256'],'codeManifestSha256':self.p['codeManifestSha256'],'normalCodeManifestSha256':self.req['newCodeManifestSha256'],'newBaselineSha256':self.req['newBaselineSha256'],'newBuilderTreeSha':self.req['newBuilderTreeSha'],'approvedAt':NOW,'expiresAt':NOW+60,'releaseAuthority':False}
    actions=[]
    def run(q=p,clock=lambda:NOW,repin=lambda *a:actions.append('repin-start')):
      return resume(self.j,envelope(self.site,RESUME_PROTOCOL,q),verify(self.site),verify(self.root),old_profile=p['oldProfileSha256'],manifest_sha=p['codeManifestSha256'],clock=clock,verify_current=lambda *a:True,repin_and_start=repin,verify_new=lambda *a:True)
    with self.assertRaises(Refused):run({**p,'newBaselineSha256':H('0')})
    with self.assertRaises(Refused):run(clock=lambda:NOW+60)
    self.assertFalse(actions)
    done=run();self.assertEqual(done['profileSha256'],p['newProfileSha256']);self.assertEqual(done['state'],'executor-resumed-no-release')
    self.assertEqual(run(clock=lambda:NOW+900),done);self.assertEqual(actions,['repin-start'])

 def test_orphan_bridge_only_reemits_exact_original_signed_terminal(self):
    self.test_review_stage_activate_and_exact_resend();t='7'*48
    (self.j.path/('v3-complete-'+t+'-terminal.json')).unlink()
    result=phase(self.j,self.owner_ack,verify(self.site),verify(self.root),restore_ticket=self.p['ticket'],review_sha=self.review_sha,profile_sha=self.p['profileSha256'],manifest_sha=self.p['codeManifestSha256'],clock=lambda:NOW+500,stage_call=lambda *a:self.fail('no stage'),activate_call=lambda *a:self.fail('no activation'),receipt_recover=lambda *a:{'completionEnvelope':self.complete_data['completionEnvelope']})
    self.assertEqual(result,self.complete_data)
 def test_resume_orphan_never_restarts_mixed_or_unknown_state(self):
    from independent_recovery_reconcile_v1 import resume,RESUME_PROTOCOL
    self.test_review_stage_activate_and_exact_resend();ticket='8'*48;root=self.stage_data['rootReceiptEnvelope'].encode();comp=self.complete_data['completionEnvelope'].encode()
    p={'protocol':RESUME_PROTOCOL,'action':'resume-executor','ticket':ticket,'v3Ticket':'7'*48,'restoreTicket':self.p['ticket'],'reviewRequestSha256':self.review_sha,'rootReceiptSha256':sha(root),'activationCompleteSha256':sha(comp),'ackSha256':sha(self.owner_ack),'oldProfileSha256':self.p['profileSha256'],'newProfileSha256':self.req['newProfileSha256'],'codeManifestSha256':self.p['codeManifestSha256'],'normalCodeManifestSha256':self.req['newCodeManifestSha256'],'newBaselineSha256':self.req['newBaselineSha256'],'newBuilderTreeSha':self.req['newBuilderTreeSha'],'approvedAt':NOW,'expiresAt':NOW+60,'releaseAuthority':False}
    raw=envelope(self.site,RESUME_PROTOCOL,p)
    def run(verified,clock=lambda:NOW,repin=lambda *a:None):
        return resume(self.j,raw,verify(self.site),verify(self.root),old_profile=p['oldProfileSha256'],manifest_sha=p['codeManifestSha256'],clock=clock,verify_current=lambda *a:True,repin_and_start=repin,verify_new=lambda *a:verified)
    with self.assertRaises(Refused):run(False)
    with self.assertRaises(Refused):run(False,clock=lambda:NOW+500,repin=lambda *a:self.fail('mixed cannot restart'))
    done=run(True,clock=lambda:NOW+500,repin=lambda *a:self.fail('already resumed cannot restart'));self.assertEqual(done['state'],'executor-resumed-no-release')
