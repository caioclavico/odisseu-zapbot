import os,tempfile,unittest
from pathlib import Path
from test_independent_recovery_reconcile_v1 import ReconcileFixture
from test_prior_restore_reconciliation_v2 import envelope,verify,H,NOW
from plan_contract import canonical,decode,sha
from independent_recovery_v1 import Enrollment
from independent_recovery_machine_v1 import parse
from independent_recovery_reconcile_v1 import RESUME_PROTOCOL
from independent_recovery_web_v1 import cycle
from repeated_recovery_v3 import PROTOCOL,ROOT_PROTOCOL,ACK_PROTOCOL,COMPLETE_PROTOCOL,ROOT_FIELDS,REQUEST

class WebCycle(unittest.TestCase):
 def setUp(self):
    x=ReconcileFixture();x.setUp();self.x=x;self.addCleanup(x.doCleanups)
    self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);d=Path(self.tmp.name).resolve()
    self.inbox=d/'in';self.out=d/'out';self.inbox.mkdir(mode=0o700);self.out.mkdir(mode=0o755);self.uid=os.getuid()
    self.actions=[];self.profile=x.p['profileSha256'];self.en=x.x.x.en
 def review(self,source):
    self.actions.append('review')
    return {'reviewRequest':canonical(self.x.req).decode(),'reviewRequestSha256':self.x.review_sha,'newBaselineEnvelope':self.x.baseline,'releaseAuthority':False}
 def stage(self,request,ticket,raw):
    x=self.x;self.actions.append('stage')
    a=decode(decode(raw)['payload'].encode());r={k:a[k] for k in ROOT_FIELDS&REQUEST}
    r.update(protocol=ROOT_PROTOCOL,kind='root-failed-release-prior-restored-no-release-v3',ticket=ticket,claimedAt=NOW,approvalSha256=sha(raw),oldProfileSha256=a['profileSha256'],physicalEvidenceSha256=H('b'),current=x.x.current)
    self.root_envelope=envelope(x.root,ROOT_PROTOCOL,r)
    return {'rootReceiptEnvelope':self.root_envelope.decode(),'newBaselineEnvelope':x.baseline}
 def activate(self,request,ticket,raw):
    x=self.x;self.actions.append('activate')
    a=decode(decode(raw)['payload'].encode());q={k:a[k] for k in ('ticket','newProfileSha256','newCodeManifestSha256','parentRootReceiptSha256','newBaselineSha256','releaseAuthority')}
    q.update(protocol=COMPLETE_PROTOCOL,kind='root-prior-recovery-activated-no-release-v3',rootReceiptSha256=sha(self.root_envelope),ackSha256=sha(raw),oldProfileSha256=a['oldProfileSha256'],parentActivationCompleteSha256=x.parent_activation,oldEpochArchiveSha256=H('c'),claimedAt=NOW)
    self.completion=envelope(x.root,COMPLETE_PROTOCOL,q)
    self.profile=x.req['newProfileSha256']
    return {'completionEnvelope':self.completion.decode()}
 def run_cycle(self):
    x=self.x
    class Adapter:
      def verify_current(s,*a):return True
      def repin_and_start(s,*a):self.actions.append('resume')
      def verify_new(s,*a):return True
    return cycle(x.j,x.x.x.x.j,self.en,verify(x.site),x.root,verify(x.root),
      lambda *a:x.x.x.obs,None,self.inbox,self.out,transport_uid=self.uid,owner_uid=self.uid,clock=lambda:NOW,
      normal_profile=self.profile,normal_manifest=x.normal_manifest,normal_builder=x.builder,normal_source=x.source,parent_activation=x.parent_activation,normal_site=verify(x.site),normal_root=verify(x.root),review_call=self.review,stage_call=self.stage,activate_call=self.activate,resume_adapter=Adapter())
 def put(self,prefix,ticket,raw):
    f=self.inbox/(prefix+ticket+'.json');f.write_bytes(raw);f.chmod(0o600);return f
 def test_full_web_composition_without_mac_or_ordinary_release(self):
    x=self.x;self.run_cycle()
    d=parse('review-ready',(self.out/'review-ready.json').read_bytes(),NOW,verify(x.root));self.assertEqual(d['reviewRequestSha256'],x.review_sha)
    a={**x.req,'protocol':PROTOCOL,'action':'reconcile-prior-restored','ticket':'7'*48,'approvedAt':NOW,'expiresAt':NOW+100}
    ap=envelope(x.site,PROTOCOL,a);f=self.put('v3-stage-',a['ticket'],ap);self.run_cycle();f.unlink()
    self.assertEqual(parse('review-stage',(self.out/'review-stage.json').read_bytes(),NOW,verify(x.root))['rootReceiptEnvelope'],self.root_envelope.decode())
    ack={k:a[k] for k in ('ticket','parentRootReceiptSha256','newProfileSha256','newEvidenceSha256','newBaselineSha256','newCodeManifestSha256','releaseAuthority')}
    ack.update(protocol=ACK_PROTOCOL,action='activate-recovered-profile',oldProfileSha256=a['profileSha256'],rootReceiptSha256=sha(self.root_envelope),approvedAt=NOW,expiresAt=NOW+100)
    ack_raw=envelope(x.site,ACK_PROTOCOL,ack);f=self.put('v3-complete-',a['ticket'],ack_raw);self.run_cycle();f.unlink()
    self.assertEqual(self.run_cycle(),'INDEPENDENT_WAIT_RESUME_NO_RELEASE')
    ticket='8'*48;p={'protocol':RESUME_PROTOCOL,'action':'resume-executor','ticket':ticket,'v3Ticket':a['ticket'],'restoreTicket':x.p['ticket'],'reviewRequestSha256':x.review_sha,'rootReceiptSha256':sha(self.root_envelope),'activationCompleteSha256':sha(self.completion),'ackSha256':sha(ack_raw),'oldProfileSha256':a['profileSha256'],'newProfileSha256':a['newProfileSha256'],'codeManifestSha256':x.p['codeManifestSha256'],'normalCodeManifestSha256':x.normal_manifest,'newBaselineSha256':a['newBaselineSha256'],'newBuilderTreeSha':x.builder,'approvedAt':NOW,'expiresAt':NOW+60,'releaseAuthority':False}
    f=self.put('resume-',ticket,envelope(x.site,RESUME_PROTOCOL,p));self.run_cycle()
    self.assertEqual(parse('resume',(self.out/'resume.json').read_bytes(),NOW,verify(x.root))['profileSha256'],self.profile)
    self.en=Enrollment(self.profile,sha(self.root_envelope),self.en.manifest_sha);self.run_cycle();f.unlink()
    self.assertEqual(self.actions,['review','stage','activate','resume'])
