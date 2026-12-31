import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_coherent_frozen_host_upgrade_v2 import FrozenUpgrade
from test_prior_restore_reconciliation_v2 import envelope,verify,H
from test_lifecycle_v2 import live
from plan_contract import Refused,sha
from coherent_frozen_host_upgrade_v2 import PROTOCOL,REQUEST
import coherent_frozen_transition_v2 as t
class SignedPhase(FrozenUpgrade):
 def setUp(self):
    super().setUp()
    self.owner=envelope(self.site,PROTOCOL,self.req)
    cur={**self.new,'claimSha256':H('6'),'enrollmentSha256':H('7')}
    self.prep={**{k:self.req[k] for k in REQUEST-{'protocol','action','approvedAt','expiresAt'}},'protocol':t.PREPARED,'kind':'root-coherent-prior-readmitted-frozen-no-release','approvalSha256':sha(self.owner),'claimedAt':150,'oldProfileSha256':self.req['profileSha256'],'current':cur,'checkpoint':live()['checkpoint'],'stage':'release-'+H('8'),'startSha256':H('9'),'releaseProofSha256':H('a'),'controllerSha256':H('b'),'sealSha256':H('c'),'maintenanceEvidenceSha256':H('d'),'newProfileSha256':H('e'),'newBaselineSha256':H('f'),'newEvidenceCodeSha256':H('1'),'newHostProfileSha256':H('2'),'newExporterSha256':H('3')}
    self.prepraw=envelope(self.signer,t.PREPARED,self.prep)
    self.sp={'protocol':t.START,'action':'start-exact-frozen-prior-only','ticket':self.ticket,'preparedReceiptSha256':sha(self.prepraw),'oldProfileSha256':self.req['profileSha256'],'newProfileSha256':self.prep['newProfileSha256'],'claimSha256':cur['claimSha256'],'enrollmentSha256':cur['enrollmentSha256'],'stage':self.prep['stage'],'startSha256':self.prep['startSha256'],'releaseProofSha256':self.prep['releaseProofSha256'],'approvedAt':151,'expiresAt':500,'releaseAuthority':False}
    self.sraw=envelope(self.site,t.START,self.sp)
    self.r={**self.prep,'protocol':t.READY,'kind':'root-coherent-prior-ready-no-candidate','preparedReceiptSha256':sha(self.prepraw),'startApprovalSha256':sha(self.sraw),'startClaimedAt':152,'readyEvidenceSha256':H('4'),'physicalEvidenceSha256':H('5'),'ready':True,'writerOpen':True,'sourceRetired':True,'telemetryReady':True}
    self.rraw=envelope(self.signer,t.READY,self.r)
 def check_prep(self,raw=None):return t.prepared(raw or self.prepraw,verify(self.signer),self.owner,verify(self.site),self.e,self.review)
 def check_start(self,raw=None,now=152):return t.start(raw or self.sraw,verify(self.site),self.prepraw,verify(self.signer),self.owner,self.e,self.review,now)
 def check_ready(self,raw=None):return t.ready(raw or self.rraw,verify(self.signer),self.prepraw,self.owner,verify(self.site),self.e,self.review,self.sraw)
 def test_complete_separate_owner_decisions(self):
    self.assertEqual(self.check_prep(),self.prep);self.assertEqual(self.check_start(),self.sp);self.assertEqual(self.check_ready(),self.r)
    a={**t.pins(self.r),'protocol':t.ACK,'action':'activate-coherent-prior-epoch','readyReceiptSha256':sha(self.rraw),'approvedAt':153,'expiresAt':500};aa=envelope(self.site,t.ACK,a)
    self.assertEqual(t.ack(aa,verify(self.site),self.rraw,self.r,154),a)
    c={**t.pins(self.r),'protocol':t.COMPLETE,'kind':'root-coherent-prior-epoch-active-no-release','readyReceiptSha256':sha(self.rraw),'ackSha256':sha(aa),'claimedAt':154,'oldNormalArchiveSha256':H('a'),'oldIndependentArchiveSha256':H('b')};cc=envelope(self.signer,t.COMPLETE,c)
    self.assertEqual(t.completion(cc,verify(self.signer),aa,verify(self.site),self.rraw,self.r),c)
    i=Ed25519PrivateKey.generate();p={**t.pins(self.r),'protocol':t.RESUME,'action':'resume-coherent-prior-epoch','readyReceiptSha256':sha(self.rraw),'activationCompleteSha256':sha(cc),'approvedAt':155,'expiresAt':300}
    self.assertEqual(t.resume(envelope(i,t.RESUME,p),verify(i),cc,c,156),p)
 def test_wrong_claim_or_release_and_expired_rejected(self):
    for p in ({**self.sp,'claimSha256':H('f')},{**self.sp,'releaseAuthority':True},{**self.sp,'preparedReceiptSha256':H('0')}):
     with self.assertRaises(Refused):self.check_start(envelope(self.site,t.START,p))
    with self.assertRaises(Refused):self.check_start(now=500)
    with self.assertRaises(Refused):self.check_ready(envelope(self.signer,t.READY,{**self.r,'ready':False}))
    with self.assertRaises(Refused):self.check_prep(envelope(self.signer,t.PREPARED,{**self.prep,'current':{**self.prep['current'],'images':{**self.prep['current']['images'],'node':'sha256:'+H('f')}}}))
 test_exact_swap_preserve_failed_receipt_and_historical_bytes=None
 test_independent_pending_job_refuses=None
 test_post_swap_refusal_retains_archive_not_fake_complete=None
 test_refusal_before_any_mutation=None
