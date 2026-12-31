"""Actual signed archived prior epochs -> distinct emergency image successor ->
normal and independent genesis, without any host/Docker mutation in this fixture.
The physical CAS and Docker copy layer have separate actual tests.
"""
import os,unittest,tempfile,pathlib,copy
from unittest.mock import patch
from test_executor_code_runtime_archive_v1 import RepairCodeArchive
from test_prior_restore_reconciliation_v2 import envelope,verify,H,R
from test_lifecycle_v2 import live as original_live
from emergency_witness_image_v1 import BASE_SOURCE,BASE_IMAGE,FIXED_SOURCE,OLD,NEW
from emergency_frozen_authority_v1 import EVIDENCE,OWNER,PROTOCOL,O_FIELDS,PINS
import emergency_frozen_transition_v1 as c
from emergency_frozen_activation_v1 import activate
from emergency_frozen_resume_guard_v1 import require_resumed
from prior_restore_activation_v2 import exact,inventory
from repeated_recovery_archive_v3 import parent_chain
from prior_restore_reconciliation_v2 import signed
from candidate_builder import exclusive
from plan_contract import canonical,decode,sha
from phase_journal import Journal
from independent_epoch_journal_v1 import open_epoch
from github_node_pack_v2 import ENROLLMENT
from entry_v2 import recovered_genesis_packet
from independent_recovery_entry_v1 import reviewed_owner
from prior_restore_host_v2 import TIMERS
from recovery_bootstrap_installer_v4 import UNIT_NAMES
from repeated_recovery_entry_v3 import pub
from emergency_frozen_entry_v1 import NORMAL_ADD

class EmergencyArchive(RepairCodeArchive):
 emergency_mode=True
 def test_real_signed_runtime_reconcile_and_future_normal_release(self):
    import test_prior_restore_reconciliation_v2 as prior
    def fixture_live(*args):
        if args:return original_live('v0.24.6',*args[1:])
        x=original_live();x['identity'].update(revision=BASE_SOURCE,version='v0.24.5',images={**x['identity']['images'],'node':BASE_IMAGE});return x
    with patch.object(prior,'live',side_effect=fixture_live):super().test_real_signed_runtime_reconcile_and_future_normal_release()
 def emergency_transition(self,x,g,oldp,oldm,oldim,oldb,oldrr,oldc,oldstage,independent_site,common):
    uid=os.getuid();old=g['current'];self.assertEqual(old['revision'],BASE_SOURCE);self.assertEqual(old['images']['node'],BASE_IMAGE)
    n=x.home/'emergency-new-code';n.mkdir(mode=0o755);nm=x.make_manifest(n,b'emergency normal');ii=x.home/'emergency-new-icode';ii.mkdir(mode=0o755);exclusive(ii/'independent_recovery_entry_v1.py',b'emergency independent',0o444);im=canonical({'protocol':'odisseu-independent-recovery-code-v1','files':{'independent_recovery_entry_v1.py':sha(b'emergency independent')}});exclusive(ii/'manifest.json',im,0o444)
    cp=decode(decode(oldrr)['payload'].encode())['checkpoint'];e={k:H('a') for k in PINS if k.endswith('Sha256')};e.update(protocol=EVIDENCE,kind='root-exact-runtime-fence-no-release',profileSha256=g['profileSha256'],parentRootReceiptSha256=g['rootReceiptSha256'],parentActivationCompleteSha256=g['activationCompleteSha256'],rootManifestSha256=sha(oldm),independentManifestSha256=sha(oldim),priorIdentity=old,stage='release-'+H('b'),checkpointFloor=cp,nodeId=H('c'),writerId=H('d'),observedAt=300,releaseAuthority=False);er=envelope(x.root,EVIDENCE,e)
    p={k:H('a') for k in O_FIELDS if k.endswith('Sha256')};p.update(protocol=PROTOCOL,action='stage-supervisor-only-frozen',ticket='9'*48,approvedAt=310,expiresAt=400,priorSourceSha=BASE_SOURCE,reviewedSourceSha=FIXED_SOURCE,version='v0.24.5',oldNodeImage=BASE_IMAGE,oldSupervisorSha256=OLD,newSupervisorSha256=NEW,profileSha256=g['profileSha256'],parentRootReceiptSha256=g['rootReceiptSha256'],parentActivationCompleteSha256=g['activationCompleteSha256'],frozenEvidenceSha256=sha(er),oldBaselineSha256=sha(oldb),oldBuilderTreeSha=oldp['builderTreeSha'],reviewedBuilderTreeSha=R('b'),reviewedExecutorSourceSha=R('c'),newNormalCodeManifestSha256=sha(nm),newIndependentCodeManifestSha256=sha(im),releaseAuthority=False,**{k:old[k] for k in ('claimSha256','enrollmentSha256','topologySha256')});o=envelope(x.site,OWNER,p)
    newimage='sha256:'+H('e');ib={'protocol':c.IMAGE_DOMAIN,'kind':'root-emergency-supervisor-only-image-verified','ticket':p['ticket'],'ownerApprovalSha256':sha(o),'frozenEvidenceSha256':sha(er),'artifactSha256':p['artifactSha256'],'status':'EMERGENCY_SUPERVISOR_ONLY_IMAGE_VERIFIED_NO_RELEASE','sourceSha':FIXED_SOURCE,'version':'v0.24.5','oldImage':BASE_IMAGE,'newImage':newimage,'oldSupervisorSha256':OLD,'newSupervisorSha256':NEW,'copyLayerSha256':H('f'),'releaseAuthority':False};ir=envelope(x.root,c.IMAGE_DOMAIN,ib)
    cur={**old,'revision':FIXED_SOURCE,'images':{**old['images'],'node':newimage},'claimSha256':H('1'),'enrollmentSha256':H('2'),'topologySha256':H('3')};stage='release-'+H('4');oldhc=decode(exact(x.base/'host-profile.json',uid,0o400));hc={**oldhc,'initial':cur,'initialStage':stage,'initialStatus':'NODE_SUCCESSOR_READMITTED_NO_RELEASE','initialExporterSha256':H('5')};hr=canonical(hc);ev=exact(x.base/'admitted_host_v2.py',uid,0o400);np={**oldp,'recoveryProtocol':'emergency-witness-image-v1','parentRootReceiptSha256':g['rootReceiptSha256'],'parentActivationCompleteSha256':g['activationCompleteSha256'],'frozenEvidenceSha256':sha(er),'imageReceiptSha256':sha(ir),'independentCodeManifestSha256':sha(im),'hostProfileSha256':sha(hr),'builderTreeSha':p['reviewedBuilderTreeSha']};nr=canonical(np);nb=envelope(x.bk,ENROLLMENT,{**signed(oldb,ENROLLMENT,verify(x.bk)),'profileSha256':sha(nr),'previousSourceSha':FIXED_SOURCE})
    phys=x.base/('emergency-witness-'+p['ticket']);phys.mkdir(mode=0o700);(phys/'promotion').mkdir(mode=0o700);pd=exclusive(phys/'promotion'/'completed-no-release.json',b'fixture completed physical CAS');nd=exclusive(phys/'native-checkpoint.json',canonical({'checkpoint':cp,'releaseAuthority':False}));maint={'current':cur,'checkpoint':cp,'promotionSha256':pd,'physicalArchiveSha256':inventory(phys/'promotion',uid),'nativeCheckpointSha256':nd,'releaseAuthority':False};r={k:H('a') for k in c.PREPARED_FIELDS if k.endswith('Sha256')};r.update({k:p[k] for k in O_FIELDS-{'protocol','action','approvedAt','expiresAt'}});r.update(protocol=c.PREPARED,kind='root-emergency-supervisor-image-readmitted-frozen',approvalSha256=sha(o),claimedAt=320,oldProfileSha256=g['profileSha256'],current=cur,checkpoint=cp,stage=stage,imageReceiptSha256=sha(ir),oldNodeId=e['nodeId'],newNodeId=H('7'),newNodeImage=newimage,newProfileSha256=sha(nr),newBaselineSha256=sha(nb),newHostProfileSha256=sha(hr),newExporterSha256=hc['initialExporterSha256'],maintenanceEvidenceSha256=sha(canonical(maint)));pr=envelope(x.root,c.PREPARED,r)
    start={k:r[k] for k in ('ticket','oldProfileSha256','newProfileSha256','stage','startSha256','releaseProofSha256','releaseAuthority')};start.update(protocol=c.START,action='start-exact-emergency-supervisor-image',emergencyImageAuthority=True,preparedReceiptSha256=sha(pr),claimSha256=cur['claimSha256'],enrollmentSha256=cur['enrollmentSha256'],approvedAt=325,expiresAt=400);sr=envelope(x.site,c.START,start)
    phases=[{'phase':v,'current':cur,'checkpoint':cp,'releaseAuthority':False} for v in ('frozen','prior-ready','telemetry')];ready={**r,'protocol':c.READY,'kind':'root-emergency-supervisor-image-ready','preparedReceiptSha256':sha(pr),'startApprovalSha256':sha(sr),'startClaimedAt':330,'readyEvidenceSha256':sha(canonical(phases)),'physicalEvidenceSha256':H('8'),'ready':True,'writerOpen':True,'sourceRetired':True,'telemetryReady':True};rr=envelope(x.root,c.READY,ready)
    t=x.base/('prior-recovery-stage-'+p['ticket']);t.mkdir(mode=0o700)
    for k,v in {'owner-approval.json':o,'root-receipt.json':rr,'new-profile.json':nr,'new-host-profile.json':hr,'new-evidence.py':ev,'new-baseline.json':nb,'old-manifest.json':oldm,'new-manifest.json':nm,'frozen-evidence.json':er,'image-proof.json':ir,'prepared-receipt.json':pr,'start-approval.json':sr,'maintenance-evidence.json':canonical(maint)}.items():exclusive(t/k,v)
    for v in phases:exclusive(t/(v['phase']+'.complete'),canonical(v))
    j=Journal(x.base/'journal',uid);ij=open_epoch(self.ibase,g['profileSha256'],g['rootReceiptSha256'],sha(oldim),previous=decode(decode(oldrr)['payload'].encode())['profileSha256'],activation=sha(oldc),uid=uid);name='emergency-witness-'+p['ticket']
    with j.lock():
        j._write(name+'-intent.json',{'approvalSha256':sha(o),'claimedAt':320,'frozenEvidenceSha256':sha(er),'releaseAuthority':False},True);j._write(name+'-prepared.json',{'envelope':pr.decode(),'envelopeSha256':sha(pr),'releaseAuthority':False},True);j._write(name+'-ready.json',{'envelope':rr.decode(),'envelopeSha256':sha(rr),'releaseAuthority':False},True)
    a=envelope(x.site,c.ACK,{**c.pins(ready),'protocol':c.ACK,'action':'activate-emergency-supervisor-epoch','readyReceiptSha256':sha(rr),'approvedAt':340,'expiresAt':420});args=common(j,ij,n,ii,a);args.update(clock=lambda:350,verify_current=lambda:ready['physicalEvidenceSha256'],verify_new=lambda *a:ready['physicalEvidenceSha256'],key_digest=lambda:r['unchangedKeysSha256'])
    done=activate(t,j,ij,**args);head=parent_chain(x.base,x.base,verify(x.site),verify(x.root),uid,installed_manifest=nm,baseline_public=x.bpub,baseline_pin=x.bpin);self.assertEqual(head['current'],cur);self.assertEqual(head['depth'],g['depth']+1);ind=decode(exact(self.ibase/'enrollment.json',uid,0o400));self.assertEqual(reviewed_owner({'approvalEnvelope':o.decode()},verify(x.site)),p)
    with self.assertRaises(FileNotFoundError):recovered_genesis_packet(x.base,np,head['profileSha256'],verify(x.site),verify(x.root),x.bpub,x.bpin,nm,lambda:ind,uid)
    perm=envelope(independent_site,c.RESUME,{**c.pins(ready),'protocol':c.RESUME,'action':'resume-emergency-supervisor-epoch','readyReceiptSha256':sha(rr),'activationCompleteSha256':sha(done),'approvedAt':355,'expiresAt':420});exclusive(t/'site-resume.json',perm);exclusive(t/'resume.intent',canonical({'permissionSha256':sha(perm),'claimedAt':360,'releaseAuthority':False}));exclusive(t/'resume.complete',canonical({'permissionSha256':sha(perm),'timers':list((*TIMERS,*[v for v in UNIT_NAMES if v.endswith('.timer')])),'releaseAuthority':False}));self.assertTrue(require_resumed(x.base,np,verify(x.site),verify(x.root),ind,uid));gen=recovered_genesis_packet(x.base,np,head['profileSha256'],verify(x.site),verify(x.root),x.bpub,x.bpin,nm,lambda:ind,uid);self.assertEqual(gen['kind'],'root-emergency-witness-image-v1-genesis');self.assertEqual(gen['current'],cur);self.assertEqual(exact(oldstage/'root-receipt.json',uid,0o400),oldrr)
    # Exact isolated normal module inventory: prior100 + reviewed pure adds,
    # no independent-only/runtime modules or ambient sys.path fallback.
    from test_normal_manifest_receipt_closure_v1 import child
    here=pathlib.Path(__file__).resolve().parent;oldnames=decode((here/'test_fixtures/coherent-repair-installed-normal-manifest.json').read_bytes())['files']
    with tempfile.TemporaryDirectory() as tmp:
        d=pathlib.Path(tmp)
        for k in set(oldnames)|NORMAL_ADD:(d/k).write_bytes((here.parent/k if k=='topology_guard_wiring.py' else here/k).read_bytes())
        ss,sp=pub(x.site);rs,rp=pub(x.root);script='''import sys,pathlib,os\nd=pathlib.Path(sys.argv[1]);sys.path.insert(0,str(d))\nfrom plan_contract import decode,pinned_ed25519_verifier,sha\nfrom entry_v2 import recovered_genesis_packet\nb=pathlib.Path(sys.argv[2]);m=pathlib.Path(sys.argv[3]).read_bytes();i=pathlib.Path(sys.argv[4]);vs=pinned_ed25519_verifier(sys.argv[5],sys.argv[6]);vr=pinned_ed25519_verifier(sys.argv[7],sys.argv[8]);p=decode((b/'profile.json').read_bytes());g=recovered_genesis_packet(b,p,sha((b/'profile.json').read_bytes()),vs,vr,sys.argv[9],sys.argv[10],m,lambda:decode(i.read_bytes()),os.getuid());assert g['kind']=='root-emergency-witness-image-v1-genesis';assert 'independent_recovery_restore_v1' not in sys.modules;print('NORMAL_ONLY_EMERGENCY_SIGNED_LINEAGE_GENESIS_PASS')'''
        result=child(d,script,x.base,x.code/'manifest.json',self.ibase/'enrollment.json',ss,sp,rs,rp,x.bpub,x.bpin);self.assertEqual(result.returncode,0,result.stderr);self.assertIn('NORMAL_ONLY_EMERGENCY_SIGNED_LINEAGE_GENESIS_PASS',result.stdout)
