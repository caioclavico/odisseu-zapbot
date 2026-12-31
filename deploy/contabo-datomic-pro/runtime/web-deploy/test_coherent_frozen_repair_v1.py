import unittest
from pathlib import Path
from unittest.mock import patch
from plan_contract import canonical,sha,Refused
from test_coherent_frozen_transition_v2 import SignedPhase
from test_prior_restore_reconciliation_v2 import envelope,verify,H
import coherent_frozen_repair_v1 as repair
class RepairedStart(SignedPhase):
 def setUp(self):
    super().setUp()
    self.fs=self.root/'failed-stage';self.fs.mkdir()
    self.arc=self.root/('coherent-frozen-upgrade-'+self.ticket);self.arc.mkdir()
    self.log=b'ACTIVE_TOPOLOGY_AND_KERNEL_PASS\nSTEADY_CONTROLLER_FENCED_NO_RELEASE\nFROZEN_START_REFUSED_PRESERVED ValueError\n'
    self.intent=canonical({'approvalSha256':sha(self.sraw),'preparedReceiptSha256':sha(self.prepraw),'claimedAt':152,'releaseAuthority':False})
    for n,b in (('start-approval.json',self.sraw),('start.intent',self.intent),('frozen.intent',canonical({'phase':'frozen','identity':self.prep['current'],'releaseAuthority':False}))):(self.fs/n).write_bytes(b)
    (self.arc/'start-frozen.log').write_bytes(self.log)
 def failed_start(self):
    with patch.object(repair,'BASE',self.root),patch.object(repair,'read',side_effect=lambda p,*a:p.read_bytes()):
     return repair.failed_start(self.fs,self.owner,self.e,self.review,self.prepraw,self.prep,verify(self.site),verify(self.signer))
 def test_exact_claimed_failed_start(self):
    a=self.failed_start();self.assertEqual(a['supersededTicket'],self.ticket);self.assertEqual(a['supersededStartLogSha256'],sha(self.log))
    self.assertEqual(a['supersededPreparedReceiptSha256'],sha(self.prepraw));self.assertEqual(a['supersededStartIntentSha256'],sha(self.intent))
    body={**self.ev,**a,'protocol':repair.EVIDENCE,'frozenIdentity':self.prep['current'],'observedAt':600}
    er=envelope(self.signer,repair.EVIDENCE,body)
    req={**self.req,**a,'protocol':repair.PROTOCOL,'ticket':'4'*48,'frozenIdentity':body['frozenIdentity'],'frozenEvidenceSha256':sha(er),'approvedAt':601,'expiresAt':900}
    self.assertEqual(repair.approval(envelope(self.site,repair.PROTOCOL,req),verify(self.site),er,verify(self.signer),602,self.review),(req,body))
    for bad in ({**req,'ticket':self.ticket},{**req,'supersededStartLogSha256':H('2')},{**req,'releaseAuthority':True}):
     with self.assertRaises(Refused):repair.approval(envelope(self.site,repair.PROTOCOL,bad),verify(self.site),er,verify(self.signer),602,self.review)
 def test_actual_observe_context_binds_prepared_failure(self):
    from unittest.mock import Mock
    from admitted_host_v2 import COHERENT_HOST_CODE_V1,HOST_CODE,DEPLOYED_WITNESS_19S_SHA
    base=self.root;stage=base/self.prep['stage'];stage.mkdir()
    seal=b'actual test seal';(stage/'seal.json').write_bytes(seal)
    prior={**self.prep,'sealSha256':sha(seal)};pr=envelope(self.signer,'odisseu-contabo-frozen-coherent-host-upgrade-v2-prepared',prior)
    # Re-sign matching synthetic prior start and exact timely claim.
    sp={**self.sp,'preparedReceiptSha256':sha(pr)};sr=envelope(self.site,'odisseu-contabo-frozen-coherent-host-upgrade-v2-start-prior',sp)
    (self.fs/'start-approval.json').write_bytes(sr);(self.fs/'start.intent').write_bytes(canonical({'approvalSha256':sha(sr),'preparedReceiptSha256':sha(pr),'claimedAt':152,'releaseAuthority':False}))
    with self.j.lock():self.j._write('coherent-frozen-'+self.ticket+'-prepared.json',{'envelope':pr.decode(),'envelopeSha256':sha(pr),'releaseAuthority':False},True)
    h=Mock();h.cfg={'hostCode':{**{n:H('a') for n in HOST_CODE},'witness_emission.py':DEPLOYED_WITNESS_19S_SHA,**COHERENT_HOST_CODE_V1}}
    x={'identity':prior['current'],'stage':stage,'top':{'roles':{n:{'id':H(str(i+1))} for i,n in enumerate(('node','writer','writer-tunnel','peer','peer-tunnel','native-reader','postgres','transactor'))}}}
    h.context.return_value=x;h.service.return_value={'ActiveState':'inactive','MainPID':'0','Result':'success'};h.marker_frozen.return_value=True;h.node_quiescent.return_value=True
    from root_node_controls_v2 import roles
    h.verify_frozen.return_value=roles(x['top'])
    # Adapt synthetic old stage to the actual named root path, then exercise
    # actual non-mutation predicate sequence, including durable journal.
    from unittest.mock import patch
    with patch.object(repair,'BASE',base),patch.object(repair,'stagefolder',return_value=self.fs),patch.object(repair,'ROOT',base/'production'),patch.object(repair,'CUT',base/'production'/'cutover'),patch.object(repair,'read',side_effect=lambda p,*a:p.read_bytes()),patch.object(repair,'quiet',return_value=True),patch.object(repair,'storage_identity',return_value=prior['storageContinuitySha256']),patch.object(repair,'boot_hash',return_value=self.ev['hostBootSha256']),patch.object(repair,'native_marker_pins',return_value=None),self.j.lock(),self.ij.lock():
     ctx=(self.fs,self.owner,self.e,self.review,pr,prior,{},h,{},verify(self.site),self.signer,None,None,self.j,self.ij)
     b,xx=repair.observe_context(ctx,lambda:600);self.assertEqual(xx,x);self.assertEqual(b['frozenIdentity'],prior['current']);self.assertEqual(b['supersededTicket'],self.ticket)
     h.node_quiescent.return_value=False
     with self.assertRaises(Refused):repair.observe_context(ctx,lambda:600)
 def test_native_marker_archival_input_exact_empty_request_and_response(self):
    from unittest.mock import Mock
    import sys
    runtime=Path(__file__).parent.parent;sys.path.insert(0,str(runtime))
    try:import native_observation as no
    finally:sys.path.remove(str(runtime))
    root=self.root/'native-fixture';proof=root/'native-proof';req=root/'native-requests';proof.mkdir(parents=True);req.mkdir()
    h=Mock();h.no._read.side_effect=lambda p,*a:p.read_bytes();h.no.parse_response.side_effect=no.parse_response
    h.c._canonical.side_effect=canonical
    pins={'pokemon-db-id':'pokemon-fixture','platform-db-id':'platform-fixture'};h.c.witness_pins.return_value={**pins,'claim-sha256':H('1')}
    x={'pins':{**pins,'claim-sha256':H('2')}}
    old_claim={'a':1};old={'claim':old_claim,'sha256':sha(canonical(old_claim))};(self.arc/'old-claim.json').write_bytes(canonical(old))
    r={'ticket':self.ticket,'frozenIdentity':{'claimSha256':old['sha256']}}
    with patch.object(repair,'ROOT',root),patch.object(repair,'BASE',self.root),patch.object(repair,'read_exact',side_effect=lambda p,*a:p.read_bytes()),patch.object(repair,'read',side_effect=lambda p,*a:p.read_bytes()):
     self.assertIsNone(repair.native_marker_pins(h,x,r))
     nonce=H('3');(proof/'ready.txt').write_bytes(b'READY_NO_AUTHORITY\n');(req/'request.txt').write_bytes(('nonce='+nonce+'\n').encode())
     a=repair.native_marker_pins(h,x,r);self.assertEqual(set(a['files']),{'ready','request'})
     response=proof/(nonce+'.txt');response.write_bytes(('nonce='+nonce+'\npokemon-db-id=pokemon-fixture\npokemon-db-basis=10\nplatform-db-id=platform-fixture\nplatform-db-basis=20\n').encode())
     b=repair.native_marker_pins(h,x,r);self.assertEqual(set(b['files']),{'ready','request','response'});self.assertEqual(b['pins'],x['pins']);self.assertNotEqual(a,b)
     response.write_bytes(response.read_bytes().replace(b'pokemon-fixture',b'foreign'))
     with self.assertRaises(ValueError):repair.native_marker_pins(h,x,r)
     response.unlink();(proof/'unknown').write_bytes(b'unknown')
     with self.assertRaises(Refused):repair.native_marker_pins(h,x,r)
 def test_no_success_or_unknown_failure_adoption(self):
    for n in ('frozen.complete','prior-ready.intent','root-receipt.json','activation.intent'):
     p=self.fs/n;p.write_bytes(b'{}')
     with self.assertRaises(Refused):self.failed_start()
     p.unlink()
    p=self.arc/'start-frozen.log'
    for b in (self.log+b'NODE_SUCCESSOR_FROZEN_RELEASE_GUARD_PASS_NO_RELEASE 1\n',b'FROZEN_START_REFUSED_PRESERVED\n'):
     p.write_bytes(b)
     with self.assertRaises(Refused):self.failed_start()
    p.write_bytes(self.log)
    (self.fs/'start.intent').write_bytes(canonical({'approvalSha256':H('2'),'preparedReceiptSha256':sha(self.prepraw),'claimedAt':152,'releaseAuthority':False}))
    with self.assertRaises(Refused):self.failed_start()
 test_complete_separate_owner_decisions=None
 test_wrong_claim_or_release_and_expired_rejected=None

class RepairFiles(RepairedStart):
 def test_frozen_exact_file_transaction_no_second_install(self):
    import os
    from admitted_host_v2 import COHERENT_HOST_CODE_V1
    from coherent_frozen_host_upgrade_v2 import GUARDED_TOPOLOGY_SHA
    from topology_guard_wiring import upgrade_guarded_templates
    from candidate_builder import exclusive
    from test_prior_restore_reconciliation_v2 import envelope
    runtime=Path(__file__).parent.parent
    historical={n:(runtime/'test_fixtures'/'coherent_v1'/n).read_bytes() if n in ('physical_topology.py','coherent_topology_observation.py') else (runtime/n).read_bytes() for n in COHERENT_HOST_CODE_V1}
    self.assertEqual({n:sha(v) for n,v in historical.items()},COHERENT_HOST_CODE_V1)
    before=self.review['oldCode'];installed={**before,**COHERENT_HOST_CODE_V1}
    previous_templates=upgrade_guarded_templates(self.ot['controller.py'],self.ot['prove-release.py'],self.ot['start-frozen.py'],self.review['oldTemplates'],before,installed)
    for n,b in historical.items():
     p=self.cr/n
     if p.exists():p.unlink()
     exclusive(p,b,0o444)
    for n,b in previous_templates.items():
     p=self.tr/n;p.unlink();exclusive(p,b)
    rv,nt=repair.plan(installed,previous_templates,self.reviewed)
    anchors=self.failed_start();body={**self.ev,**anchors,'protocol':repair.EVIDENCE,'frozenIdentity':self.prep['current'],'observedAt':600};er=envelope(self.signer,repair.EVIDENCE,body)
    req={**self.req,**anchors,'protocol':repair.PROTOCOL,'ticket':'4'*48,'frozenIdentity':body['frozenIdentity'],'frozenEvidenceSha256':sha(er),'approvedAt':601,'expiresAt':900}
    req.update(oldHostCodeManifestSha256=sha(canonical(rv['oldCode'])),newHostCodeManifestSha256=sha(canonical(rv['newCode'])),oldTemplateSha256=sha(canonical(rv['oldTemplates'])),newTemplateSha256=sha(canonical(rv['newTemplates'])))
    target=self.root/('coherent-frozen-repair-'+req['ticket'])
    with self.j.lock():self.j._write('coherent-frozen-'+self.ticket+'-prepared.json',{'envelopeSha256':sha(self.prepraw),'envelope':self.prepraw.decode(),'releaseAuthority':False},True)
    physical={**{k:True for k in repair.FLAGS},'identity':body['frozenIdentity'],'hostBootSha256':body['hostBootSha256'],'releaseAuthority':False}
    def invoke():
     with self.j.lock(),self.ij.lock():
      return repair.install_repair_frozen_only(target,self.cr,self.tr,rv,previous_templates,nt,self.reviewed,owner_raw=envelope(self.site,repair.PROTOCOL,req),verify_site=verify(self.site),evidence_raw=er,verify_root=verify(self.signer),clock=lambda:602,journal=self.j,independent_journal=self.ij,verify_frozen=lambda _:physical,provenance=lambda *_:self.reviewed,uid=os.getuid())
    result=invoke();self.assertFalse(result['releaseAuthority']);self.assertEqual((target/'old'/'physical_topology.py').read_bytes(),historical['physical_topology.py']);self.assertEqual((target/'old'/'coherent_topology_observation.py').read_bytes(),historical['coherent_topology_observation.py'])
    self.assertEqual(self.j._checked('active.json'),self.failed);self.assertTrue((self.fs/'frozen.intent').exists());self.assertFalse((self.fs/'frozen.complete').exists())
    self.assertTrue(all((self.cr/n).read_bytes()==v for n,v in self.reviewed.items()))
    with self.assertRaises(Refused):invoke()

class Render(unittest.TestCase):
 def test_pure_stage_render_and_failure_before_claim(self):
    from coherent_frozen_repair_runtime_v1 import render_new_stage
    old='release-'+H('1');new='release-'+H('2');claim=H('3')
    status='PRIOR_READMITTED_NO_RELEASE';marker='PRIOR_FROZEN_RELEASE_GUARD_PASS_NO_RELEASE';bases={'pokemon-db-basis':1,'platform-db-basis':2}
    cfg={'stage':old,'status':status,'priorClaim':claim,'priorBases':bases,'frozenMarker':marker}
    c=f"OLD_CLAIM={claim!r}\nBASES={bases!r}\nSTAGE={old!r}\n".encode();pr=f"STAGE={old!r}\nOTHER_STAGE={old!r}\nSTATUS={status!r}\n".encode()
    st=f"STAGE={old!r}\nSTATUS={status!r}\nC={sha(c)!r}\nP={sha(pr)!r}\nMARKER={marker!r}\n".encode();templates={'controller.py':c,'prove-release.py':pr,'start-frozen.py':st}
    c2,p2,s2=render_new_stage(templates,cfg,H('4'),{'pokemon-db-basis':2,'platform-db-basis':3},new)
    self.assertIn(H('4').encode(),c2);self.assertIn(new.encode(),p2);self.assertIn(sha(c2).encode(),s2)
    for bad in ({**cfg,'priorClaim':H('f')},{**cfg,'frozenMarker':'WRONG'}):
     with self.assertRaises(Refused):render_new_stage(templates,bad,H('4'),bases,new)
    with self.assertRaises(Refused):render_new_stage(templates,cfg,H('4'),{'pokemon-db-basis':0,'platform-db-basis':2},new)
