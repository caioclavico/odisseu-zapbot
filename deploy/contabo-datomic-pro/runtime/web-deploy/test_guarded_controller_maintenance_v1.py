"""Real file swap and fault guards in a disposable fixture; no Docker/systemd."""
import os,pathlib,sys,unittest
from unittest.mock import patch
import test_runtime_incident_transition_v1 as fixture
from test_prior_restore_reconciliation_v2 import envelope,verify,H
from plan_contract import canonical,sha,Refused
from candidate_builder import exclusive
import guarded_controller_maintenance_v1 as g
import runtime_incident_transition_v1 as v

class GuardedFiles(fixture.Incident):
 def setUp(self):
    super().setUp();self.cr=self.j.path/'controller';self.tr=self.j.path/'templates';self.archive=self.j.path/'guard-archive';self.cr.mkdir(mode=0o700);self.tr.mkdir(mode=0o700)
    self.old={n:('fixture-'+n).encode() for n in g.HOST_CODE};self.old['witness_emission.py']=(pathlib.Path(__file__).parent.parent/'test_fixtures'/'deployed_witness_emission_19s.py').read_bytes();self.oldcode={n:sha(b) for n,b in self.old.items()}
    for n,b in self.old.items():exclusive(self.cr/n,b,0o400)
    self.ot={n:('old fixture template '+n).encode() for n in g.TEMPLATES};self.nt={n:('new fixture template '+n).encode() for n in g.TEMPLATES}
    for n,b in self.ot.items():exclusive(self.tr/n,b)
    runtime=pathlib.Path(__file__).parent.parent;self.c=(runtime/'test_fixtures/first_guard/physical_topology.py').read_bytes();self.guard=(runtime/'test_fixtures/first_guard/topology_cycle_guard.py').read_bytes()
    with patch.object(g,'OLD_TOPOLOGY_SHA',self.oldcode['physical_topology.py']):self.review,_=g.plan(self.oldcode,self.ot,self.c,self.guard,lambda *a:self.nt)
    self.req.update(oldHostCodeManifestSha256=sha(canonical(self.review['oldCode'])),newHostCodeManifestSha256=sha(canonical(self.review['newCode'])),oldTemplateSha256=sha(canonical(self.review['oldTemplates'])),guardedTemplateSha256=sha(canonical(self.review['newTemplates'])));self.p.update(self.req);self.raw=envelope(self.site,v.PROTOCOL,self.p);self.frozen={'identity':self.repaired,'controllerInactive':True,'frameAbsent':True,'writerFrozen':True,'nodeQuiescent':True,'sourceRetired':True,'topologyVerified':True,'releaseAuthority':False}
    self.drain={'status':'ROOT_DRAIN_FROZEN_NO_RELEASE','enrollmentSha256':self.repaired['enrollmentSha256'],**{k:H('5') for k in ('drainSha256','preparedSha256','controllerBindingSha256','controllerStopEvidenceSha256')}}
    with self.j.lock():self.j._write('runtime-incident-'+self.p['ticket']+'-intent.json',{'approvalSha256':sha(self.raw),'claimedAt':150,'priorIdentity':self.repaired},True)
 def invoke(self,verify_frozen=None,collector=None):
    with self.j.lock():return g.install_after_drain(self.archive,self.cr,self.tr,self.review,self.ot,self.nt,self.c if collector is None else collector,self.guard,owner_raw=self.raw,verify_site=verify(self.site),incident_evidence=self.e,incident_evidence_sha=self.esh,journal=self.j,claimed_at=150,verify_frozen=verify_frozen or (lambda:self.frozen),drain_receipt=self.drain,expected_identity=self.repaired,uid=os.getuid())
 def test_exact_file_swap_no_release(self):
    r=self.invoke();self.assertFalse(r['releaseAuthority']);self.assertEqual((self.cr/'physical_topology.py').read_bytes(),self.c);self.assertEqual((self.cr/'topology_cycle_guard.py').read_bytes(),self.guard);self.assertEqual((self.archive/'old'/'physical_topology.py').read_bytes(),self.old['physical_topology.py']);self.assertTrue(all((self.tr/n).read_bytes()==b for n,b in self.nt.items()));self.assertTrue(all((self.cr/n).read_bytes()==self.old[n] for n in g.HOST_CODE if n!='physical_topology.py'))
    with self.assertRaises(Refused):self.invoke()
 def test_refused_before_any_swap(self):
    for probe,collector in ((lambda:{**self.frozen,'sourceRetired':False},None),(None,b'wrong reviewed bytes')):
        with self.assertRaises(Refused):self.invoke(probe,collector)
        self.assertFalse(self.archive.exists());self.assertEqual((self.cr/'physical_topology.py').read_bytes(),self.old['physical_topology.py'])
 def test_post_swap_refusal_preserves_archive(self):
    calls=[]
    def probe():calls.append(1);return self.frozen if len(calls)<3 else {**self.frozen,'frameAbsent':False}
    with self.assertRaises(Refused):self.invoke(probe)
    self.assertTrue((self.archive/'intent.json').exists());self.assertFalse((self.archive/'complete.json').exists());self.assertEqual((self.archive/'old'/'physical_topology.py').read_bytes(),self.old['physical_topology.py'])
 test_authentic_two_decision_chain=None
 test_partial_operation_preserved_and_no_repeat=None
 test_wrong_evidence_digest_or_source_never_claims=None
 test_same_boot_and_cold_disjoint=None
 test_archive_legacy_exact_receipts=None
