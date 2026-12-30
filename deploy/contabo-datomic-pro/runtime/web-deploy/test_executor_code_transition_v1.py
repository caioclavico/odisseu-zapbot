import unittest
from copy import deepcopy
from plan_contract import canonical,sha,Refused
from test_prior_restore_reconciliation_v2 import envelope,verify,H,R
from test_runtime_incident_transition_v1 import Incident
from independent_recovery_entry_v1 import reviewed_owner
from independent_recovery_v1 import Enrollment
from independent_recovery_machine_v1 import envelope as machine,parse
import executor_code_transition_v1 as v

class ExecutorCode(unittest.TestCase):
 def setUp(self):
    x=Incident();x.setUp();self.addCleanup(x.doCleanups);self.x=x
    p={k:H('1') for k in v.REQUEST if k.endswith('Sha256')};p.update({k:H('2') for k in p if k.startswith('new')});p.update(priorIdentity=x.final,oldBuilderTreeSha=R('1'),newBuilderTreeSha=R('2'),reviewedSourceSha=R('3'),normalLineageSha256=sha(b'[]'),normalPriorReleaseReceiptSha256=p['parentRootReceiptSha256'],releaseAuthority=False);self.req=p
    self.p={**p,'protocol':v.PROTOCOL,'action':'install-reviewed-executor-code','ticket':'8'*48,'approvedAt':100,'expiresAt':400};self.raw=envelope(x.site,v.PROTOCOL,self.p)
    self.r={**p,'protocol':v.ROOT,'kind':'root-executor-code-staged-no-release','ticket':self.p['ticket'],'approvalSha256':sha(self.raw),'claimedAt':150,'current':p['priorIdentity']};self.rr=envelope(x.root,v.ROOT,self.r)
    pins={k:self.r[k] for k in v.PINS-{'rootReceiptSha256'}};pins['rootReceiptSha256']=sha(self.rr)
    self.ack=envelope(x.site,v.ACK,{**pins,'protocol':v.ACK,'action':'activate-executor-code-epoch','approvedAt':200,'expiresAt':400})
    self.c=envelope(x.root,v.COMPLETE,{**pins,'protocol':v.COMPLETE,'kind':'root-executor-code-active-no-release','ackSha256':sha(self.ack),'oldNormalArchiveSha256':H('7'),'oldIndependentArchiveSha256':H('8'),'claimedAt':250})
    self.resume=envelope(x.independent,v.RESUME,{**pins,'protocol':v.RESUME,'action':'resume-executor-code-epoch','approvalSha256':sha(self.raw),'ackSha256':sha(self.ack),'activationCompleteSha256':sha(self.c),'approvedAt':260,'expiresAt':500})
 def test_authentic_chain_and_entry_recognizes_actual_incident(self):
    x=self.x;self.assertEqual(reviewed_owner({'approvalEnvelope':x.raw.decode()},verify(x.site)),x.p)
    self.assertEqual(reviewed_owner({'approvalEnvelope':self.raw.decode()},verify(x.site)),self.p)
    self.assertEqual(v.root_receipt(self.rr,verify(x.root),self.raw,verify(x.site)),self.r)
    self.assertEqual(v.resume(self.resume,verify(x.independent),self.c,verify(x.root),self.ack,verify(x.site),self.rr,self.raw,270)['newProfileSha256'],self.req['newProfileSha256'])
    for raw in (envelope(x.independent,v.PROTOCOL,self.p),envelope(x.site,'arbitrary',{**self.p,'protocol':'arbitrary'})):
        with self.assertRaises(Refused):reviewed_owner({'approvalEnvelope':raw.decode()},verify(x.site))
 def test_wrong_current_or_nonempty_epoch_refused(self):
    x=self.x
    with self.assertRaises(Refused):v.root_receipt(envelope(x.root,v.ROOT,{**self.r,'current':x.repaired}),verify(x.root),self.raw,verify(x.site))
    with self.assertRaises(Refused):v.approval(envelope(x.site,v.PROTOCOL,{**self.p,'normalLineageSha256':H('d')}),verify(x.site),150)
    with self.assertRaises(Refused):v.resume(self.resume,verify(x.independent),self.c,verify(x.root),self.ack,verify(x.site),self.rr,self.raw,500)
 def test_independent_new_epoch_machine_heartbeat(self):
    x=self.x;owner=reviewed_owner({'approvalEnvelope':self.raw.decode()},verify(x.site));self.assertEqual(owner['reviewedSourceSha'],self.req['reviewedSourceSha'])
    e=Enrollment(self.req['newProfileSha256'],sha(self.rr),self.req['newIndependentCodeManifestSha256'])
    d={'kind':'recovery-root-heartbeat-v1','profileSha256':e.profile_sha,'codeManifestSha256':e.manifest_sha,'parentRootReceiptSha256':e.parent_root_sha,'releaseAuthority':False}
    self.assertEqual(parse('heartbeat-root',machine('heartbeat-root',d,x.independent,270),270,verify(x.independent)),d)
