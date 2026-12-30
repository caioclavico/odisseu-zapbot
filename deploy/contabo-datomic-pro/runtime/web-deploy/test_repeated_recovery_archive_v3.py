import os,copy,unittest
from test_prior_restore_activation_v2 import ActivationE2E
from test_prior_restore_reconciliation_v2 import envelope,verify,H,R,NOW
from test_lifecycle_v2 import plan,candidate,live
from prior_restore_activation_v2 import activate,EPOCH_DIRS,exact
from repeated_recovery_archive_v3 import parent_chain
from phase_journal import Journal
from candidate_builder import exclusive
from plan_contract import canonical,decode,sha,Refused
import repeated_recovery_v3 as v

class MultiEpoch(unittest.TestCase):
 def setUp(self):
    x=ActivationE2E();x.setUp();self.addCleanup(x.doCleanups);x.setup_epoch();x.execute();self.x=x
 def extend(self,n):
    x=self.x;uid=os.getuid();pr=parent_chain(x.base,x.base,verify(x.site),verify(x.root),uid)
    old=pr['current'];op=exact(x.base/'profile.json',uid,0o400);oh=exact(x.base/'host-profile.json',uid,0o400);ob=exact(x.base/'public-baseline.json',uid,0o400)
    oldm=exact(x.code/'manifest.json',uid,0o444);oldclaim=x.r['new-claim'] if n==2 else self.last
    newclaim={**oldclaim['claim'],'instance_id':f'synthetic-epoch-{n}','lease_id':f'synthetic-lease-{n}'}
    digest=v.physical_claim_digest(newclaim);self.last={'status':'CLAIMED_NO_AUTHORITY','sha256':digest,'claim':newclaim}
    new={**old,'claimSha256':digest,'enrollmentSha256':sha(f'enroll-{n}'.encode())};l=copy.deepcopy(x.l);l['identity']=new
    pl=copy.deepcopy(x.p);pl.update(current=old,profileSha256=sha(op),priorReleaseReceiptSha256=None)
    f=copy.deepcopy(x.failed);f.update(ticket=str(n)*48,planSha256=sha(canonical(pl)))
    fs=sha(canonical(f));c=copy.deepcopy(x.c);c.update(current=old,profileSha256=sha(op),proofTicket=str(n+3)*48,prepareTicket=str(n+4)*48)
    led=copy.deepcopy(x.r);led.update({'failed-active':f,'failed-plan':pl,'old-claim':oldclaim,'new-claim':self.last})
    for k in ('intent','readmitted','release.complete','telemetry-complete'):led[k]['failedReleaseSha256']=fs
    led['intent'].update(oldIdentity=old,oldClaimSha256=old['claimSha256'],planSha256=f['planSha256'])
    led['readmitted'].update(oldClaimSha256=old['claimSha256'],newClaimSha256=digest,enrollmentSha256=new['enrollmentSha256'],stage='release-'+sha(f'stage-{n}'.encode()))
    led['release.complete']['enrollmentSha256']=new['enrollmentSha256']
    led['telemetry-complete']['new'].update(claimSha256=digest,enrollmentSha256=new['enrollmentSha256'])
    led['telemetry-complete']['exporterSha256']=sha(f'export-{n}'.encode())
    links=[{k:canonical(val) for k,val in led.items()}];rec=v.recovery_digest(links)
    np=decode(op);nh=canonical({**decode(oh),'initial':new,'initialStage':led['readmitted']['stage'],'initialExporterSha256':led['telemetry-complete']['exporterSha256']})
    ev=f'evidence-{n}'.encode();np.update(recoveryProtocol='v3',parentRootReceiptSha256=pr['rootReceiptSha256'],parentActivationCompleteSha256=pr['activationCompleteSha256'],hostProfileSha256=sha(nh),evidenceSha256=sha(ev),priorRestoreEvidenceSha256=rec,builderTreeSha=R(str(n)));nr=canonical(np)
    from prior_restore_reconciliation_v2 import signed
    from github_node_pack_v2 import ENROLLMENT
    oldb=signed(ob,ENROLLMENT,verify(x.bk));nb=envelope(x.bk,ENROLLMENT,{**oldb,'profileSha256':sha(nr)})
    nc=x.home/f'code-{n}';nc.mkdir(mode=0o755);nm=x.make_manifest(nc,f'code-{n}'.encode())
    p={'protocol':v.PROTOCOL,'action':'reconcile-prior-restored','ticket':str(n+6)*48,'approvedAt':NOW-1,'expiresAt':NOW+60,'profileSha256':sha(op),'parentRootReceiptSha256':pr['rootReceiptSha256'],'parentActivationCompleteSha256':pr['activationCompleteSha256'],'failedReleaseTicket':f['ticket'],'failedReleaseSha256':fs,'failedSourceSha':f['sourceSha'],'planSha256':f['planSha256'],'candidateProofSha256':sha(canonical(c)),'recoveryEvidenceSha256':rec,'oldBaselineSha256':sha(ob),'newBaselineSha256':sha(nb),'newProfileSha256':sha(nr),'newCodeManifestSha256':sha(nm),'oldBuilderTreeSha':decode(op)['builderTreeSha'],'newBuilderTreeSha':np['builderTreeSha'],'reviewedSourceSha':R('f'),'releaseAuthority':False}
    stable=H('7');p['newEvidenceSha256']=v.reenrollment_evidence(p,new,stable,op,nr,oh,nh,ob,nb,nm,links,x.bpub,x.bpin,lambda *a:True,lambda k,policy:x.data[k])
    ap=envelope(x.site,v.PROTOCOL,p);j=Journal(x.base/'journal',uid)
    with j.lock():
       for name,val in [('active.json',f),('candidate-pipeline-active.json',c),('candidate-proved-'+c['proofTicket']+'.json',c),(f['ticket']+'.json',{**f,'phase':'claimed','receipts':[]})]:j._write(name,val,True)
    r=v.stage(j,ap,verify(x.site),lambda:(pl,links,l),lambda p:pr,lambda *a:stable,lambda *a:p['newEvidenceSha256'],lambda:NOW,x.root.sign,verify(x.root))
    stage=x.base/('prior-recovery-stage-'+p['ticket']);stage.mkdir(mode=0o700)
    for name,b in [('owner-approval.json',ap),('root-receipt.json',r),('new-profile.json',nr),('new-host-profile.json',nh),('new-evidence.py',ev),('new-baseline.json',nb),('old-manifest.json',oldm),('new-manifest.json',nm)]:exclusive(stage/name,b)
    a={k:p[k] for k in ('ticket','parentRootReceiptSha256','newProfileSha256','newEvidenceSha256','newBaselineSha256','newCodeManifestSha256','releaseAuthority')}
    a.update(protocol=v.ACK_PROTOCOL,action='activate-recovered-profile',rootReceiptSha256=sha(r),oldProfileSha256=p['profileSha256'],approvedAt=NOW,expiresAt=NOW+60);ack=envelope(x.site,v.ACK_PROTOCOL,a)
    complete=activate(stage,j,base=x.base,code=x.code,config=x.config,new_code=nc,inbox=x.inbox,outbox=x.out,transport_uid=uid,ack_raw=ack,verify_site=verify(x.site),verify_root=verify(x.root),sign_root=x.root.sign,verify_staged=lambda *a:True,verify_authority=lambda:stable,verify_new=lambda *a:stable,quiescent=lambda:True,clock=lambda:NOW,owner_uid=uid,repeat=True)
    self.assertFalse(v.signed(complete,v.COMPLETE_PROTOCOL,verify(x.root))['releaseAuthority'])
    self.assertEqual((stage/'old-epoch'/'journal'/'active.json').read_bytes(),canonical(f))
    self.assertFalse((stage/'old-epoch'/'journal'/(f['ticket']+'-complete.json')).exists())
    return stage,pr
 def test_two_repeated_activations_and_archive_tamper(self):
    s2,p2=self.extend(2);s3,p3=self.extend(3)
    self.assertEqual(p2['depth'],1);self.assertEqual(p3['depth'],2)
    g=parent_chain(self.x.base,self.x.base,verify(self.x.site),verify(self.x.root),os.getuid())
    self.assertEqual(g['depth'],3)
    # even an unrelated archived blob edit invalidates full archive proof
    exclusive(s2/'old-epoch'/'transactions'/'unexpected',b'tampered')
    with self.assertRaisesRegex(Refused,'repeat-archive-inventory'):parent_chain(self.x.base,self.x.base,verify(self.x.site),verify(self.x.root),os.getuid())

 def test_parent_signed_manifest_must_match_installed(self):
    x=self.x
    self.assertEqual(parent_chain(x.base,x.base,verify(x.site),verify(x.root),os.getuid(),installed_manifest=x.newm)['depth'],1)
    with self.assertRaisesRegex(Refused,'repeat-archive-installed-manifest'):
       parent_chain(x.base,x.base,verify(x.site),verify(x.root),os.getuid(),installed_manifest=b'wrong manifest')
