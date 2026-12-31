import copy,os,pathlib,tempfile,unittest,sys
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
runtime=pathlib.Path(__file__).resolve().parent.parent
sys.path.append(str(runtime))
try:
 import coherent_frozen_host_upgrade_v2 as g
 from topology_guard_wiring import wire_templates,OLD_TOPOLOGY_SHA,DEPLOYED_WITNESS_SHA
finally:
 sys.path.remove(str(runtime))
from plan_contract import canonical,sha,Refused
from phase_journal import Journal
from candidate_builder import exclusive
from test_prior_restore_reconciliation_v2 import envelope,verify,H
from test_lifecycle_v2 import live
SYNTHETIC=b"""HASHES={}
def run():
    require_code()
    import physical_topology as t,witness_emission as w
    cycle=w.build_emitter(receipt,sign,timed('local-retirement',closure),timed('topology',lambda:t.verify_local_preflight(plan,'active')),timed('native',native),timed('publish',publish),revoke)
    try:
        while True:
            elapsed.clear();seq+=1;st=time.monotonic();ok=cycle();print(ok)
            if not ok:break
    finally:
        revoke()
"""
from admitted_host_v2 import HOST_CODE,GUARDED_TOPOLOGY_SHA,GUARD_SHA,COHERENT_HOST_CODE

class FrozenUpgrade(unittest.TestCase):
 def setUp(self):
    self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=pathlib.Path(self.tmp.name).resolve()
    self.cr=self.root/'controller';self.tr=self.root/'templates';jn=self.root/'journal';ij=self.root/'independent'
    for d in (self.cr,self.tr,jn,ij):d.mkdir(mode=0o700)
    self.j=Journal(jn,os.getuid());self.ij=Journal(ij,os.getuid())
    self.site=Ed25519PrivateKey.generate();self.signer=Ed25519PrivateKey.generate();self.ticket='3'*48;self.ar=self.root/('coherent-frozen-upgrade-'+self.ticket)
    runtime=pathlib.Path(__file__).parent.parent
    self.old={n:('fixture-'+n).encode() for n in HOST_CODE}
    self.old['witness_emission.py']=(runtime/'test_fixtures/deployed_witness_emission_19s.py').read_bytes()
    self.old['physical_topology.py']=(runtime/'test_fixtures/first_guard/physical_topology.py').read_bytes()
    self.old['topology_cycle_guard.py']=(runtime/'test_fixtures/first_guard/topology_cycle_guard.py').read_bytes()
    for n,v in self.old.items():exclusive(self.cr/n,v,0o444)
    oldcode={n:sha(v) for n,v in self.old.items()};original={k:v for k,v in oldcode.items() if k!='topology_cycle_guard.py'};original['physical_topology.py']=OLD_TOPOLOGY_SHA
    c=SYNTHETIC.replace(SYNTHETIC.splitlines()[0],('HASHES='+repr(original)).encode(),1)
    proof=f"def main():\n    need(a=='{OLD_TOPOLOGY_SHA}' and b=='{DEPLOYED_WITNESS_SHA}')\n".encode()
    historical_start={n:original[n] for n in ('host_controller.py','physical_topology.py','witness_emission.py')}
    start=f"def main():\n    need(controller=='{sha(c)}' and proof=='{sha(proof)}')\n    expected_hashes={historical_start!r}\n".encode()
    first={'controller.py':sha(c),'prove-release.py':sha(proof),'start-frozen.py':sha(start)}
    self.ot=wire_templates(c,proof,start,first,GUARDED_TOPOLOGY_SHA,GUARD_SHA)
    for n,v in self.ot.items():exclusive(self.tr/n,v)
    self.reviewed={n:(runtime/n).read_bytes() for n in COHERENT_HOST_CODE}
    self.review,self.nt=g.plan(oldcode,self.ot,self.reviewed)
    old=live()['identity'];self.new={**old,'claimSha256':H('e'),'enrollmentSha256':H('f')}
    self.failed={'ticket':'1'*48,'planSha256':H('7'),'state':'failed-preserved','phase':'candidate_readmitted','reason':'manual-reconciliation-required'}
    self.candidate={'stage':'proved','releaseAuthority':False}
    with self.j.lock():self.j._write('active.json',self.failed,True);self.j._write('candidate-pipeline-active.json',self.candidate,True)
    self.ev={'protocol':g.EVIDENCE,'kind':'root-exact-frozen-prior-no-release','profileSha256':H('1'),'parentRootReceiptSha256':H('2'),'parentActivationCompleteSha256':H('3'),'independentCodeManifestSha256':H('8'),'storageContinuitySha256':H('a'),'failedReleaseTicket':self.failed['ticket'],'candidateProofSha256':sha(canonical(self.candidate)),'failedReleaseSha256':sha(canonical(self.failed)),'failedPlanSha256':H('7'),'previousIdentity':old,'frozenIdentity':self.new,'hostBootSha256':H('4'),'checkpointFloor':live()['checkpoint'],'observedAt':100,'releaseAuthority':False,**{k:True for k in g.FLAGS}}
    exclusive(self.ij.path/'epoch-anchor.json',canonical({'profileSha256':H('1'),'parentRootReceiptSha256':H('2'),'activationCompleteSha256':H('3'),'codeManifestSha256':H('8'),'previousProfileSha256':H('9'),'releaseAuthority':False}))
    self.e= envelope(self.signer,g.EVIDENCE,self.ev);self.req={k:self.ev[k] for k in g.PINS}
    self.req.update(protocol=g.PROTOCOL,action='install-reviewed-coherent-host-code-frozen-only',ticket=self.ticket,frozenEvidenceSha256=sha(self.e),oldHostCodeManifestSha256=sha(canonical(self.review['oldCode'])),newHostCodeManifestSha256=sha(canonical(self.review['newCode'])),oldTemplateSha256=sha(canonical(self.review['oldTemplates'])),newTemplateSha256=sha(canonical(self.review['newTemplates'])),oldNormalCodeManifestSha256=H('a'),newNormalCodeManifestSha256=H('b'),newIndependentCodeManifestSha256=H('c'),oldBaselineSha256=H('d'),oldBuilderTreeSha='c'*40,unchangedKeysSha256=H('e'),reviewedSourceSha='a'*40,reviewedBuilderTreeSha='b'*40,approvedAt=120,expiresAt=1800,releaseAuthority=False)
    self.frozen={**{k:True for k in g.FLAGS},'identity':self.new,'hostBootSha256':H('4'),'releaseAuthority':False}
 def invoke(self,probe=None,request=None,reviewed=None,provenance=None,clock=lambda:150):
    with self.j.lock(),self.ij.lock():
     return g.install_frozen_only(self.ar,self.cr,self.tr,self.review,self.ot,self.nt,reviewed if reviewed is not None else self.reviewed,owner_raw=envelope(self.site,g.PROTOCOL,request or self.req),verify_site=verify(self.site),evidence_raw=self.e,verify_root=verify(self.signer),clock=clock,journal=self.j,independent_journal=self.ij,verify_frozen=probe or (lambda _:self.frozen),provenance=provenance or (lambda *_:self.reviewed),uid=os.getuid())
 def test_exact_historical_start_subset_expands_to_complete_manifest(self):
    import ast
    from topology_guard_wiring import WiringRefused,encode_tree
    def rewrite(mapping):
     t=ast.parse(self.ot['start-frozen.py']);a=next(n for n in ast.walk(t) if isinstance(n,ast.Assign) and isinstance(n.targets[0],ast.Name) and n.targets[0].id=='expected_hashes');a.value=ast.parse(repr(mapping),mode='eval').body
     return {**self.ot,'start-frozen.py':encode_tree(t)}
    def pins(raw):
     t=ast.parse(raw);return ast.literal_eval(next(n.value for n in ast.walk(t) if isinstance(n,ast.Assign) and isinstance(n.targets[0],ast.Name) and n.targets[0].id=='expected_hashes'))
    historic=pins(self.ot['start-frozen.py']);self.assertEqual(set(historic),{'host_controller.py','physical_topology.py','topology_cycle_guard.py','witness_emission.py'})
    self.assertEqual(pins(self.nt['start-frozen.py']),self.review['newCode'])
    _,full=g.plan(self.review['oldCode'],rewrite(self.review['oldCode']),self.reviewed);self.assertEqual(pins(full['start-frozen.py']),self.review['newCode'])
    for bad in ({k:v for k,v in historic.items() if k!='host_controller.py'},{**historic,'unknown.py':'f'*64},{**historic,'host_controller.py':'f'*64},{**historic,'native_observation.py':self.review['oldCode']['native_observation.py']}):
     with self.assertRaises(WiringRefused):g.plan(self.review['oldCode'],rewrite(bad),self.reviewed)
 def test_exact_swap_preserve_failed_receipt_and_historical_bytes(self):
    done=self.invoke();self.assertFalse(done['releaseAuthority'])
    self.assertEqual(self.j._checked('active.json'),self.failed)
    self.assertTrue(all((self.cr/n).read_bytes()==b for n,b in self.reviewed.items()))
    for n in g.EXISTING:self.assertEqual((self.ar/'old'/n).read_bytes(),self.old[n])
    for n in g.TEMPLATES:self.assertEqual((self.ar/'old'/n).read_bytes(),self.ot[n]);self.assertEqual((self.tr/n).read_bytes(),self.nt[n])
    for n in self.old.keys()-set(g.EXISTING):self.assertEqual((self.cr/n).read_bytes(),self.old[n])
    with self.assertRaises(Refused):self.invoke()
 def test_refusal_before_any_mutation(self):
    for kwargs in ({'probe':lambda _:{**self.frozen,'sourceRetired':False}},{'request':{**self.req,'newTemplateSha256':H('8')}},{'reviewed':{**self.reviewed,'holder_kernel_continuity.py':b'wrong'}},{'provenance':lambda *_:{}},{'clock':lambda:1800}):
     with self.assertRaises(Refused):self.invoke(**kwargs)
     self.assertFalse(self.ar.exists());self.assertFalse((self.j.path/('coherent-frozen-'+self.ticket+'-intent.json')).exists())
 def test_independent_pending_job_refuses(self):
    with self.ij.lock():self.ij._write('diagnose-claimed.json',{'releaseAuthority':False},True)
    with self.assertRaises(Refused):self.invoke()
    self.assertFalse(self.ar.exists())
 def test_post_swap_refusal_retains_archive_not_fake_complete(self):
    def probe(code):return {**self.frozen,'frameAbsent':False} if code==self.review['newCode'] else self.frozen
    with self.assertRaises(Refused):self.invoke(probe=probe)
    self.assertTrue((self.ar/'intent.json').exists());self.assertFalse((self.ar/'complete.json').exists())
    self.assertEqual(self.j._checked('active.json'),self.failed)
    with self.assertRaises(Refused):self.invoke()
