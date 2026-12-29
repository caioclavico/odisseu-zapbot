import copy
import os
import pathlib
import tempfile
import unittest
from candidate_pipeline_v2 import CandidatePipeline,TrustedPipeline,PROTOCOL,ACTIVE
from lifecycle_v2 import LocalProfile,CAPABILITIES
from phase_journal import Journal
from plan_contract import canonical,sha,Refused
from test_lifecycle_v2 import live,candidate,plan,proof_records,pin,H,NOW,envelope,VERIFY,LifecycleTest

class CandidatePipelineTest(LifecycleTest):
    # Reuse tested release fixture without re-running its test cases in this class.
    def setUp(self):
        super().setUp()
        self.next=candidate(live('v0.24.5','9','9'))
        self.calls_build=0;self.calls_prove=0;self.fail_proof=False
        self.artifact=b'synthetic immutable artifact'
        self.plan=plan(self.live,self.next)
        pin(self.plan,proof_records(self.plan))
        self.pipeline=CandidatePipeline(self.j,self.profile,
            TrustedPipeline(lambda *a:True,lambda:copy.deepcopy(self.live),self.prep,self.prove,
                lambda p,t,s:s['identity']['version']==p['version']),VERIFY)
    def prep(self,*a):
        self.calls_build+=1;return {'candidate':self.next,'buildReceiptSha256':H('a')}
    def prove(self,*a):
        self.calls_prove+=1
        if self.fail_proof:raise ValueError('synthetic proof failure')
        return {'checkpoint':self.plan['checkpoint'],'proofsSha256':sha(canonical(self.plan['proofs']))}
    def q(self,action,tid,current=None):
        base={'protocol':PROTOCOL,'ticket':tid*48,'action':action,'sourceSha':self.next['revision'],
              'version':self.next['version'],'issuedAt':NOW-1,'expiresAt':NOW+60}
        if action=='prepare':base.update(artifactSha256=sha(self.artifact),artifactSize=len(self.artifact))
        else:base.update(prepareTicket=current['ticket'],prepareReceiptSha256=current['receiptSha256'],observationWindowAuthorized=True)
        return envelope(PROTOCOL,base)
    def prep_and_prove(self,p='a',q='b'):
        r=self.pipeline.prepare(self.q('prepare',p),self.artifact,lambda:NOW)
        s=self.pipeline.prove(self.q('prove',q,r),lambda:NOW)
        self.assertEqual(s['state'],'completed-no-release');self.assertFalse(s['releaseAuthority'])
        return s
    def test_pipeline_release_and_successor_without_deleting_prior(self):
        self.prep_and_prove()
        self.assertEqual(self.calls_build,1);self.assertEqual(self.calls_prove,1)
        with self.assertRaises(Refused):self.pipeline.prepare(self.q('prepare','c'),self.artifact,lambda:NOW)
        r=self.run_plan(self.plan,'8')
        terminal=self.j._checked(r['ticket']+'-complete.json')
        self.pipeline.consume(self.plan,terminal)
        self.assertFalse((self.j.path/ACTIVE).exists())
        self.assertTrue((self.j.path/('candidate-consumed-'+'a'*48+'.json')).exists())
        self.next=candidate(live('v0.24.6','7','7'))
        self.plan=plan(self.live,self.next);pin(self.plan,proof_records(self.plan))
        self.prep_and_prove('c','d')
        self.assertEqual(self.calls_build,2);self.assertEqual(self.calls_prove,2)
    def test_bad_artifact_and_failed_proof_never_retry(self):
        with self.assertRaises(Refused):
            self.pipeline.prepare(self.q('prepare','a'),b'wrong artifact',lambda:NOW)
        r=self.pipeline.prepare(self.q('prepare','a'),self.artifact,lambda:NOW)
        self.fail_proof=True
        with self.assertRaises(ValueError):self.pipeline.prove(self.q('prove','b',r),lambda:NOW)
        self.fail_proof=False
        with self.assertRaises(Refused):self.pipeline.prove(self.q('prove','c',r),lambda:NOW)
        self.assertEqual(self.calls_prove,1);self.assertEqual(self.j._checked(ACTIVE)['stage'],'failed-preserved')
    def test_prepare_expires_during_provenance_no_claim_build_or_active(self):
        now=[NOW]
        def provenance(*a):now[0]=NOW+60;return True
        self.pipeline.adapter=TrustedPipeline(provenance,lambda:copy.deepcopy(self.live),self.prep,self.prove,lambda *a:True)
        with self.assertRaises(Refused):self.pipeline.prepare(self.q('prepare','a'),self.artifact,lambda:now[0])
        self.assertEqual(self.calls_build,0)
        self.assertFalse((self.j.path/ACTIVE).exists())
        self.assertFalse((self.j.path/('candidate-ticket-'+'a'*48+'.json')).exists())

    def test_prove_expires_during_observe_keeps_prepared_without_claim(self):
        r=self.pipeline.prepare(self.q('prepare','a'),self.artifact,lambda:NOW)
        before=self.j._checked(ACTIVE);now=[NOW]
        def observe():now[0]=NOW+60;return copy.deepcopy(self.live)
        self.pipeline.adapter=TrustedPipeline(lambda *a:True,observe,self.prep,self.prove,lambda *a:True)
        with self.assertRaises(Refused):self.pipeline.prove(self.q('prove','b',r),lambda:now[0])
        self.assertEqual(self.calls_prove,0)
        self.assertEqual(self.j._checked(ACTIVE),before)
        self.assertFalse((self.j.path/('candidate-ticket-'+'b'*48+'.json')).exists())

    def test_proof_window_requires_explicit_signed_consent_before_claim(self):
        r=self.pipeline.prepare(self.q('prepare','a'),self.artifact,lambda:NOW)
        before=self.j._checked(ACTIVE)
        q={'protocol':PROTOCOL,'ticket':'b'*48,'action':'prove','sourceSha':self.next['revision'],
          'version':self.next['version'],'issuedAt':NOW-1,'expiresAt':NOW+60,
          'prepareTicket':r['ticket'],'prepareReceiptSha256':r['receiptSha256']}
        for request in (q,{**q,'observationWindowAuthorized':False},{**q,'observationWindowAuthorized':'true'}):
            with self.assertRaises(Refused):self.pipeline.prove(envelope(PROTOCOL,request),lambda:NOW)
            self.assertEqual(self.calls_prove,0);self.assertEqual(self.j._checked(ACTIVE),before)
            self.assertFalse((self.j.path/('candidate-ticket-'+'b'*48+'.json')).exists())


    def test_claim_timestamp_is_durable_in_ticket_and_receipt(self):
        r=self.pipeline.prepare(self.q('prepare','a'),self.artifact,lambda:NOW)
        self.assertEqual(self.j._checked(ACTIVE)['prepareClaimedAt'],NOW)
        self.assertEqual(self.j._checked('candidate-ticket-'+'a'*48+'.json')['claimedAt'],NOW)
        self.pipeline.prove(self.q('prove','b',r),lambda:NOW+1)
        self.assertEqual(self.j._checked(ACTIVE)['proofClaimedAt'],NOW+1)
        self.assertEqual(self.j._checked('candidate-ticket-'+'b'*48+'.json')['claimedAt'],NOW+1)

    def test_candidate_consumption_requires_exact_terminal_and_plan(self):
        self.prep_and_prove()
        with self.assertRaises(Exception):self.pipeline.consume(self.plan,{'ticket':'8'*48})
        self.assertTrue((self.j.path/ACTIVE).exists())

# Don’t duplicate inherited tests from the base fixture; its standalone module
# is discovered separately. Inheritance is used only for the shared adapter.
for name in list(vars(LifecycleTest)):
    if name.startswith('test_'):setattr(CandidatePipelineTest,name,None)

del LifecycleTest

if __name__=='__main__':unittest.main()
