import unittest,copy
from test_normal_release_lineage_v4 import NormalLineage
from test_prior_restore_reconciliation_v2 import envelope,verify,H,R,NOW
from plan_contract import canonical,decode,sha,Refused
from prior_restore_reconciliation_v2 import physical_claim_digest
import normal_prior_restore_v4 as v

class NormalPriorRecovery(unittest.TestCase):
 def setUp(self):
    x=NormalLineage();x.setUp();self.addCleanup(x.doCleanups);self.prepare_case(x)
 def prepare_case(self,x):
    self.x=x;x.append(1);x.append(2);f=x.fail();self.failed=f;self.lineage=x.run_chain(f)
    self.plan=decode((x.b/'plans'/(f['planSha256']+'.json')).read_bytes());self.old=self.plan['current'];self.c={k:self.plan[k] for k in ('current','candidate','sourceSha','version','profileSha256','checkpoint')}
    self.c.update(stage='proved',releaseAuthority=False,proofsSha256=sha(canonical(self.plan['proofs'])),proofTicket='a'*48,prepareTicket='b'*48)
    with x.j.lock():
        x.j._write('candidate-pipeline-active.json',self.c,True);x.j._write('candidate-proved-'+'a'*48+'.json',self.c,True)
    claim={**x.claim,'instance_id':'fresh-recovery','lease_id':'fresh-lease'};d=physical_claim_digest(claim);self.new={**self.old,'claimSha256':d,'enrollmentSha256':H('9')}
    self.live=copy.deepcopy(x.current);self.live.update(identity=self.new,node=x.top['roles']['node']['id'])
    fsha=sha(canonical(f));cp=self.plan['checkpoint'];stage='release-'+H('6')
    self.raw={k:canonical(z) for k,z in {'failed-active':f,'failed-plan':self.plan,'intent':{'status':'PRIOR_0245_DRAIN_RECOVERY_INTENT_NO_RELEASE','oldIdentity':self.old,'planSha256':f['planSha256'],'oldClaimSha256':self.old['claimSha256'],'failedReleaseSha256':fsha,'releaseAuthority':False},'readmitted':{'status':'PRIOR_0245_SAME_HOLDERS_READMITTED_NO_RELEASE','failedReleaseSha256':fsha,'oldClaimSha256':self.old['claimSha256'],'newClaimSha256':d,'enrollmentSha256':self.new['enrollmentSha256'],'topologySha256':self.old['topologySha256'],'checkpoint':cp,'stage':stage,'releaseAuthority':False},'old-topology':x.top,'old-claim':{'status':'CLAIMED_NO_AUTHORITY','sha256':self.old['claimSha256'],'claim':x.claim},'new-claim':{'status':'CLAIMED_NO_AUTHORITY','sha256':d,'claim':claim},'native-checkpoint':{'checkpoint':cp,'receiptSha256':H('c'),'releaseAuthority':False},'release.complete':{'status':'PRIOR_0245_WHATSAPP_READY_NO_CANDIDATE','failedReleaseSha256':fsha,'enrollmentSha256':self.new['enrollmentSha256'],'releaseLogSha256':H('a'),'freshProofSha256':H('b'),'releaseAuthority':False},'telemetry-complete':{'status':'PRIOR_0245_TELEMETRY_RECOVERED','failedReleaseSha256':fsha,'releaseAuthority':False,'timerActive':True,'new':{'enrollmentSha256':self.new['enrollmentSha256'],'claimSha256':d,'topologySha256':self.old['topologySha256'],'node':self.live['node'],'nodeImage':self.old['images']['node']},'exporterSha256':H('e'),'schemaSha256':H('f')}}.items()}
    self.anchor={**x.anchor,'depth':2};self.q={'protocol':v.PROTOCOL,'action':'reconcile-prior-restored','ticket':'8'*48,'profileSha256':x.profile,'parentRootReceiptSha256':x.anchor['rootReceiptSha256'],'parentActivationCompleteSha256':x.anchor['activationCompleteSha256'],'normalLineageSha256':self.lineage['normalLineageSha256'],'normalPriorReleaseReceiptSha256':self.lineage['normalPriorReleaseReceiptSha256'],'normalPriorIdentity':self.old,'oldBaselineSeedSha256':sha(self.lineage['seedBaseline']),'oldBaselineSha256':sha(self.lineage['effectiveBaseline']),'failedReleaseTicket':f['ticket'],'failedReleaseSha256':fsha,'failedSourceSha':f['sourceSha'],'planSha256':f['planSha256'],'candidateProofSha256':sha(canonical(self.c)),'recoveryEvidenceSha256':v.recovery_digest([self.raw]),'newEvidenceSha256':H('4'),'newBaselineSha256':sha(b'new-baseline'),'newCodeManifestSha256':sha(b'new-code'),'newProfileSha256':H('5'),'oldBuilderTreeSha':R('d'),'newBuilderTreeSha':R('d'),'reviewedSourceSha':R('f'),'approvedAt':NOW,'expiresAt':NOW+60,'releaseAuthority':False}
 def run_stage(self):
    x=self.x;ap=envelope(x.key,v.PROTOCOL,self.q)
    root=v.stage(x.j,ap,verify(x.key),lambda:(self.plan,[self.raw],self.live),lambda p:self.anchor,lambda *a:self.lineage,lambda *a:H('7'),lambda *a:H('4'),lambda:NOW,x.key.sign,verify(x.key))
    return ap,root
 def test_v4_after_two_normal_successes_and_later_failure(self):
    ap,root=self.run_stage();rr=v.signed(root,v.ROOT_PROTOCOL,verify(self.x.key));self.assertEqual(rr['current'],self.new);self.assertEqual(rr['normalPriorIdentity'],self.old)
    a={k:rr[k] for k in ('ticket','oldProfileSha256','newProfileSha256','parentRootReceiptSha256','newEvidenceSha256','newBaselineSha256','newCodeManifestSha256','normalLineageSha256','normalPriorReleaseReceiptSha256','releaseAuthority')}
    a.update(protocol=v.ACK_PROTOCOL,action='activate-recovered-profile',rootReceiptSha256=sha(root),approvedAt=NOW,expiresAt=NOW+60)
    ack=envelope(self.x.key,v.ACK_PROTOCOL,a);self.assertEqual(v.verify_activation_ack(ack,verify(self.x.key),root,verify(self.x.key),ap,NOW,b'new-baseline',b'new-code'),a)
    self.assertEqual(decode((self.x.j.path/'active.json').read_bytes()),self.failed)
 def test_v4_rejects_wrong_prior_and_legacy_domain(self):
    self.q['normalPriorReleaseReceiptSha256']=H('0')
    with self.assertRaisesRegex(Refused,'v4-normal-lineage-pin'):self.run_stage()
    import repeated_recovery_v3 as v3
    with self.assertRaises(Refused):v3.approval(envelope(self.x.key,v.PROTOCOL,self.q),verify(self.x.key),NOW)

class NormalPriorArchive(unittest.TestCase):
 def test_real_signed_v4_archive_after_two_successes(self):
    import os
    from test_repeated_recovery_archive_v3 import MultiEpoch
    from prior_restore_activation_v2 import activate,exact
    from repeated_recovery_archive_v3 import parent_chain
    from phase_journal import Journal
    from candidate_builder import exclusive
    from github_node_pack_v2 import ENROLLMENT
    from prior_restore_reconciliation_v2 import signed
    m=MultiEpoch();m.setUp();self.addCleanup(m.doCleanups);m.extend(2);z=m.x;uid=os.getuid()
    anchor=parent_chain(z.base,z.base,verify(z.site),verify(z.root),uid)
    x=NormalLineage();x.b=z.base;x.j=Journal(z.base/'journal',uid);x.key=z.bk;x.pub=z.bpub;x.pin=z.bpin
    x.profile=anchor['profileSha256'];x.anchor=anchor;x.current=__import__('test_lifecycle_v2').live();x.current['identity']=anchor['current']
    x.raw=exact(z.base/'public-baseline.json',uid,0o400);x.baseline=signed(x.raw,ENROLLMENT,verify(x.key))
    case=NormalPriorRecovery();case.prepare_case(x)
    oldp=exact(z.base/'profile.json',uid,0o400);oldh=exact(z.base/'host-profile.json',uid,0o400);om=exact(z.code/'manifest.json',uid,0o444)
    n=decode(oldp);nh=canonical({**decode(oldh),'initial':case.new,'initialStatus':'NODE_SUCCESSOR_READMITTED_NO_RELEASE','initialStage':decode(case.raw['readmitted'])['stage'],'initialExporterSha256':decode(case.raw['telemetry-complete'])['exporterSha256']});ev=b'synthetic-v4-evidence'
    n.update(recoveryProtocol='v4',normalLineageSha256=case.lineage['normalLineageSha256'],normalPriorReleaseReceiptSha256=case.lineage['normalPriorReleaseReceiptSha256'],oldBaselineSeedSha256=sha(case.lineage['seedBaseline']),parentRootReceiptSha256=anchor['rootReceiptSha256'],parentActivationCompleteSha256=anchor['activationCompleteSha256'],priorRestoreEvidenceSha256=v.recovery_digest([case.raw]),hostProfileSha256=sha(nh),evidenceSha256=sha(ev))
    nr=canonical(n);nb=envelope(z.bk,ENROLLMENT,{**x.baseline,'profileSha256':sha(nr)})
    nc=z.home/'v4-next';nc.mkdir(mode=0o755);nm=z.make_manifest(nc,b'v4-code')
    case.q.update(ticket='c'*48,newProfileSha256=sha(nr),newBaselineSha256=sha(nb),newCodeManifestSha256=sha(nm),oldBuilderTreeSha=n['builderTreeSha'],newBuilderTreeSha=n['builderTreeSha'])
    ap=envelope(z.site,v.PROTOCOL,case.q);stable=H('7')
    root=v.stage(x.j,ap,verify(z.site),lambda:(case.plan,[case.raw],case.live),lambda p:anchor,lambda *a:case.lineage,lambda *a:stable,lambda *a:case.q['newEvidenceSha256'],lambda:NOW,z.root.sign,verify(z.root))
    t=z.base/('prior-recovery-stage-'+case.q['ticket']);t.mkdir(mode=0o700)
    for k,b in [('owner-approval.json',ap),('root-receipt.json',root),('new-profile.json',nr),('new-host-profile.json',nh),('new-evidence.py',ev),('new-baseline.json',nb),('old-manifest.json',om),('new-manifest.json',nm)]:exclusive(t/k,b)
    rr=v.signed(root,v.ROOT_PROTOCOL,verify(z.root));a={k:rr[k] for k in ('ticket','oldProfileSha256','newProfileSha256','parentRootReceiptSha256','newEvidenceSha256','newBaselineSha256','newCodeManifestSha256','normalLineageSha256','normalPriorReleaseReceiptSha256','releaseAuthority')}
    a.update(protocol=v.ACK_PROTOCOL,action='activate-recovered-profile',rootReceiptSha256=sha(root),approvedAt=NOW,expiresAt=NOW+60);ack=envelope(z.site,v.ACK_PROTOCOL,a)
    complete=activate(t,x.j,base=z.base,code=z.code,config=z.config,new_code=nc,inbox=z.inbox,outbox=z.out,transport_uid=uid,ack_raw=ack,verify_site=verify(z.site),verify_root=verify(z.root),sign_root=z.root.sign,verify_staged=lambda *a:True,verify_authority=lambda:stable,verify_new=lambda *a:stable,quiescent=lambda:True,clock=lambda:NOW,owner_uid=uid,normal_advance=True)
    self.assertEqual(v.verify_completion(complete,verify(z.root),ack,verify(z.site),root,ap,nb,nm)['normalLineageSha256'],case.lineage['normalLineageSha256'])
    g=parent_chain(z.base,z.base,verify(z.site),verify(z.root),uid,installed_manifest=nm,baseline_public=z.bpub,baseline_pin=z.bpin)
    self.assertEqual(g['current'],case.new);self.assertEqual(g['depth'],3);self.assertEqual((t/'old-epoch'/'journal'/'active.json').read_bytes(),canonical(case.failed))
    self.assertEqual(len(list((t/'old-epoch'/'journal').glob('[0-9]*-complete.json'))),2)
