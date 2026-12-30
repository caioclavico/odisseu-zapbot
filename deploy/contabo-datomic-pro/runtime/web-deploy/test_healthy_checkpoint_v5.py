import os,copy,unittest
from test_repeated_recovery_archive_v3 import MultiEpoch
from test_normal_release_lineage_v4 import NormalLineage
from test_prior_restore_reconciliation_v2 import envelope,verify,H,R,NOW
from test_lifecycle_v2 import live
from prior_restore_activation_v2 import exact
from repeated_recovery_archive_v3 import parent_chain
from phase_journal import Journal
from candidate_builder import exclusive
from github_node_pack_v2 import ENROLLMENT
from prior_restore_reconciliation_v2 import signed
from plan_contract import canonical,decode,sha,Refused
import healthy_checkpoint_v5 as v
from healthy_checkpoint_activation_v5 import activate
class HealthyCheckpoint(unittest.TestCase):
 def setUp(self):
    m=MultiEpoch();m.setUp();self.addCleanup(m.doCleanups);m.extend(2);self.z=m.x;z=self.z;uid=os.getuid()
    a=parent_chain(z.base,z.base,verify(z.site),verify(z.root),uid,include_history=True);self.history=a.pop('history');self.a=a
    x=NormalLineage();x.b=z.base;x.j=Journal(z.base/'journal',uid);x.key=z.bk;x.pub=z.bpub;x.pin=z.bpin;x.profile=a['profileSha256'];x.anchor=a;x.current=live();x.current['identity']=a['current'];x.raw=exact(z.base/'public-baseline.json',uid,0o400);x.baseline=signed(x.raw,ENROLLMENT,verify(x.key));self.x=x
    for i in range(1,9):x.append(i)
    self.lineage=x.run_chain();self.op=exact(z.base/'profile.json',uid,0o400);self.oh=exact(z.base/'host-profile.json',uid,0o400);self.om=exact(z.code/'manifest.json',uid,0o444);self.ev=exact(z.base/'admitted_host_v2.py',uid,0o400)
    self.nh=canonical({**decode(self.oh),'initial':self.lineage['current'],'initialStage':self.lineage['lastStage'],'initialStatus':'NODE_SUCCESSOR_READMITTED_NO_RELEASE','initialExporterSha256':self.lineage['lastExporterSha256']})
    n=decode(self.op);n.update(recoveryProtocol='v5-checkpoint',parentRootReceiptSha256=a['rootReceiptSha256'],parentActivationCompleteSha256=a['activationCompleteSha256'],normalLineageSha256=self.lineage['normalLineageSha256'],normalPriorReleaseReceiptSha256=self.lineage['normalPriorReleaseReceiptSha256'],oldBaselineSeedSha256=sha(self.lineage['seedBaseline']),hostProfileSha256=sha(self.nh),independentCodeManifestSha256=H('c'),ancestorEvidenceSha256=v.history_digest(self.history))
    self.nr=canonical(n);self.nb=envelope(z.bk,ENROLLMENT,{**x.baseline,'profileSha256':sha(self.nr)})
    self.nc=z.home/'checkpoint-code';self.nc.mkdir(mode=0o755);self.nm=z.make_manifest(self.nc,exact(z.code/'entry_v2.py',uid,0o444));self.assertEqual(self.om,self.nm)
    self.q={'protocol':v.PROTOCOL,'action':'checkpoint-healthy-prior','ticket':'b'*48,'approvedAt':NOW,'expiresAt':NOW+60,'oldProfileSha256':sha(self.op),'parentRootReceiptSha256':a['rootReceiptSha256'],'parentActivationCompleteSha256':a['activationCompleteSha256'],'priorIdentity':self.lineage['current'],'normalLineageSha256':self.lineage['normalLineageSha256'],'normalPriorReleaseReceiptSha256':self.lineage['normalPriorReleaseReceiptSha256'],'oldBaselineSeedSha256':sha(self.lineage['seedBaseline']),'oldBaselineSha256':sha(self.lineage['effectiveBaseline']),'newBaselineSha256':sha(self.nb),'normalCodeManifestSha256':sha(self.om),'independentCodeManifestSha256':H('c'),'builderTreeSha':n['builderTreeSha'],'reviewedSourceSha':R('f'),'newProfileSha256':sha(self.nr),'ancestorDepth':len(self.history),'ancestorEvidenceSha256':n['ancestorEvidenceSha256'],'reason':'normal-bound','releaseAuthority':False}
    self.stable=H('7');self.q['newEvidenceSha256']=self.proof(self.q,a,self.lineage,self.history,self.stable)
 def proof(self,p,a,l,h,s):
    z=self.z;return v.reenrollment_evidence(p,a,l,h,s,self.op,self.nr,self.oh,self.nh,l['seedBaseline'],self.nb,self.om,self.ev,z.bpub,z.bpin,lambda k,policy:z.data[k])
 def stage(self):
    z=self.z;ap=envelope(z.site,v.PROTOCOL,self.q);root=v.stage(self.x.j,ap,verify(z.site),lambda p:(self.a,self.lineage,self.history,self.stable),self.proof,lambda:NOW,z.root.sign,verify(z.root));return ap,root
 def test_checkpoint_after_eight_and_old_archive_anchor(self):
    z=self.z;ap,root=self.stage();rr=v.signed(root,v.ROOT_PROTOCOL,verify(z.root));t=z.base/('prior-recovery-stage-'+self.q['ticket']);t.mkdir(mode=0o700)
    for n,b in [('owner-approval.json',ap),('root-receipt.json',root),('new-profile.json',self.nr),('new-host-profile.json',self.nh),('new-evidence.py',self.ev),('new-baseline.json',self.nb),('old-manifest.json',self.om),('new-manifest.json',self.nm)]:exclusive(t/n,b)
    a={k:rr[k] for k in v.PINS-{'rootReceiptSha256'}};a.update(protocol=v.ACK_PROTOCOL,action='activate-healthy-checkpoint',rootReceiptSha256=sha(root),approvedAt=NOW,expiresAt=NOW+60);ack=envelope(z.site,v.ACK_PROTOCOL,a)
    c=activate(t,self.x.j,base=z.base,code=z.code,config=z.config,new_code=self.nc,inbox=z.inbox,outbox=z.out,transport_uid=os.getuid(),ack_raw=ack,verify_site=verify(z.site),verify_root=verify(z.root),sign_root=z.root.sign,verify_staged=lambda *a:True,verify_authority=lambda:self.stable,verify_new=lambda *a:self.stable,history=self.history,quiescent=lambda:True,clock=lambda:NOW,owner_uid=os.getuid())
    self.assertFalse(v.verify_completion(c,verify(z.root),ack,verify(z.site),root,ap,self.nb,self.nm)['releaseAuthority'])
    g=parent_chain(z.base,z.base,verify(z.site),verify(z.root),os.getuid(),installed_manifest=self.om,baseline_public=z.bpub,baseline_pin=z.bpin,include_history=True)
    self.assertEqual(g['depth'],1);self.assertEqual(g['current'],rr['current']);self.assertEqual(g['history'][0]['protocol'],v.ROOT_PROTOCOL)
    self.assertEqual(len(list((t/'old-epoch'/'journal').glob('[0-9]*-complete.json'))),8);self.assertFalse((t/'old-epoch'/'journal'/'active.json').exists());self.assertFalse(list((z.base/'journal').iterdir()))
    q={k:a[k] for k in v.PINS};q.update(protocol=v.RESUME_PROTOCOL,action='resume-healthy-checkpoint',ackSha256=sha(ack),activationCompleteSha256=sha(c),approvalSha256=sha(ap),approvedAt=NOW,expiresAt=NOW+60)
    # A new ordinary release starts at the same restored current identity,
    # but a fresh epoch and genesis; no lifetime Mac-bound release count.
    nxt=NormalLineage();nxt.b=z.base;nxt.j=Journal(z.base/'journal',os.getuid());nxt.key=z.bk;nxt.pub=z.bpub;nxt.pin=z.bpin;nxt.profile=g['profileSha256'];nxt.anchor={k:v for k,v in g.items() if k!='history'};nxt.current=copy.deepcopy(self.x.current);nxt.raw=self.nb;nxt.baseline=signed(self.nb,ENROLLMENT,verify(z.bk));nxt.append(9)
    self.assertEqual(len(nxt.run_chain()['edges']),1)
    self.assertEqual(v.verify_resume(envelope(z.site,v.RESUME_PROTOCOL,q),verify(z.site),c,verify(z.root),ack,verify(z.site),root,ap,self.nb,self.nm,NOW),q)
 def test_wrong_history_or_early_checkpoint_refuses(self):
    from independent_recovery_machine_v1 import envelope as machine_envelope,parse
    from normal_release_lineage_v4 import advance_event
    raw=machine_envelope('normal-advance',advance_event(self.lineage,self.a,sha(self.om)),self.z.root,NOW)
    self.assertGreater(len(raw),65536);self.assertLessEqual(len(raw),131072)
    self.assertEqual(parse('normal-advance',raw,NOW,verify(self.z.root))['normalLineageSha256'],self.lineage['normalLineageSha256'])
    with self.assertRaises(Refused):v.predecessor({**self.q,'ancestorEvidenceSha256':H('0')},self.a,self.lineage,self.history)
    with self.assertRaises(Refused):v.predecessor({**self.q,'reason':'ancestry-bound'},self.a,self.lineage,self.history)
