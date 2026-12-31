"""Actual filesystem/Ed25519 lineage: cold -> incident -> code-only ->
ordinary successful release -> later failed candidate. No real holder action."""
import os,unittest,copy
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from plan_contract import canonical,decode,sha,Refused
from phase_journal import Journal
from candidate_builder import exclusive
from prior_restore_activation_v2 import exact
from repeated_recovery_archive_v3 import parent_chain
from prior_restore_reconciliation_v2 import signed
from github_node_pack_v2 import ENROLLMENT
from independent_epoch_journal_v1 import new_epoch,open_epoch
from test_prior_restore_reconciliation_v2 import envelope,verify,H,R,NOW
from test_cold_bootstrap_v4 import ColdBootstrap
from test_runtime_incident_transition_v1 import Incident
from runtime_incident_execution_v1 import execute
from runtime_incident_evidence_v1 import topology,PROTOCOL as EV
import runtime_incident_transition_v1 as inc
from runtime_incident_activation_v1 import activate as activate_incident
import executor_code_runtime_reconcile_v1 as code
from executor_code_runtime_activation_v1 import activate
from executor_code_runtime_resume_guard_v1 import require_resumed
from test_normal_release_lineage_v4 import NormalLineage
from test_lifecycle_v2 import live
from repeated_recovery_entry_v3 import pub
from independent_recovery_entry_v1 import reviewed_owner
from prior_restore_host_v2 import TIMERS
from recovery_bootstrap_installer_v4 import UNIT_NAMES

class ReconcileCodeArchive(unittest.TestCase):
 repair_mode=False
 def test_real_signed_runtime_reconcile_and_future_normal_release(self):
    cb=ColdBootstrap();cb.setUp();self.addCleanup(cb.doCleanups);x=cb.x;uid=os.getuid()
    self.ibase=x.home/'independent';self.icode=x.home/'icode';self.icfg=x.home/'icfg';self.ii=x.home/'ii';self.io=x.home/'io'
    for d,m in ((self.ibase,0o700),(self.icode,0o755),(self.icfg,0o755),(self.ii,0o700),(self.io,0o755)):d.mkdir(mode=m)
    def ibundle(path,b):
        exclusive(path/'independent_recovery_entry_v1.py',b,0o444);m=canonical({'protocol':'odisseu-independent-recovery-code-v1','files':{'independent_recovery_entry_v1.py':sha(b)}});exclusive(path/'manifest.json',m,0o444);return m
    im=ibundle(self.icode,b'old independent')
    independent_site=Ed25519PrivateKey.generate();site_spki,site_pin=pub(independent_site)
    cb.im=sha(im);cp=decode(cb.np);cp['independentCodeManifestSha256']=cb.im;cb.np=canonical(cp);cb.nb=envelope(x.bk,ENROLLMENT,{**signed(cb.ob,ENROLLMENT,verify(x.bk)),'profileSha256':sha(cb.np)})
    cb.q.update(independentCodeManifestSha256=cb.im,newProfileSha256=sha(cb.np),newBaselineSha256=sha(cb.nb),independentSiteSPKI=site_spki,independentSiteKeySha256=site_pin);cb.q['newEvidenceSha256']=cb.verify_config(cb.q,cb.stable)
    cb.test_distinct_owner_archive_and_genesis_history()
    a=parent_chain(x.base,x.base,verify(x.site),verify(x.root),uid,baseline_public=x.bpub,baseline_pin=x.bpin)
    oldraw=exact(x.base/'profile.json',uid,0o400);oldp=decode(oldraw);oh=exact(x.base/'host-profile.json',uid,0o400);om=exact(x.code/'manifest.json',uid,0o444);ob=exact(x.base/'public-baseline.json',uid,0o400)
    rootspki,rootpin=pub(x.root);ie={'protocol':'odisseu-contabo-independent-recovery-enrollment-v1','profileSha256':a['profileSha256'],'codeManifestSha256':sha(im),'parentRootReceiptSha256':a['rootReceiptSha256'],'normalCodeManifestSha256':sha(om),'normalRootSPKI':rootspki,'normalRootPin':rootpin,'siteSPKI':site_spki,'sitePin':site_pin,'mode':'full-recovery'}
    exclusive(self.ibase/'enrollment.json',canonical(ie));exclusive(self.icfg/'transport-profile.json',canonical({'protocol':'odisseu-contabo-independent-recovery-service-v1','profileSha256':a['profileSha256'],'codeManifestSha256':sha(im),'mode':'full-recovery'}),0o444)
    ij=new_epoch(self.ibase,a['profileSha256'],a['rootReceiptSha256'],sha(im),uid=uid)
    fixture=Incident();fixture.setUp();self.addCleanup(fixture.doCleanups);fixture.old=a['current'];fixture.repaired={**fixture.old,'claimSha256':H('3'),'enrollmentSha256':H('4')};fixture.final={**fixture.old,'claimSha256':H('5'),'enrollmentSha256':H('6')};fixture.root=x.root;fixture.site=x.site;fixture.j=Journal(x.base/'journal',uid)
    fixture.e.update(oldProfileSha256=a['profileSha256'],parentRootReceiptSha256=a['rootReceiptSha256'],parentActivationCompleteSha256=a['activationCompleteSha256'],oldPriorIdentity=fixture.old,newPriorIdentity=fixture.repaired,**topology(cb.nt,cb.nt,fixture.old,fixture.repaired));fixture.eraw=envelope(x.root,EV,fixture.e);fixture.esh=sha(fixture.eraw)
    nc=x.home/'incident-new-code';nc.mkdir(mode=0o755);nm=x.make_manifest(nc,b'incident normal');nic=x.home/'incident-new-icode';nic.mkdir(mode=0o755);ni=ibundle(nic,b'incident independent');host=decode(oh);newhost={**host,'initial':fixture.final,'hostCode':{'physical_topology.py':H('d')},'template':{'hashes':{'controller.py':H('e')}}};nh=canonical(newhost);ev=b'incident evidence fixture'
    np={**{k:v for k,v in oldp.items() if k not in ('bootstrapEvidenceSha256','coldEvidenceSha256')},'recoveryProtocol':'runtime-incident-v1','parentRootReceiptSha256':a['rootReceiptSha256'],'parentActivationCompleteSha256':a['activationCompleteSha256'],'normalLineageSha256':sha(b'[]'),'normalPriorReleaseReceiptSha256':a['rootReceiptSha256'],'incidentEvidenceSha256':fixture.esh,'independentCodeManifestSha256':sha(ni),'hostProfileSha256':sha(nh),'evidenceSha256':sha(ev),'builderTreeSha':R('4')};nr=canonical(np);nb=envelope(x.bk,ENROLLMENT,{**signed(ob,ENROLLMENT,verify(x.bk)),'profileSha256':sha(nr)})
    fixture.req.update(oldProfileSha256=a['profileSha256'],parentRootReceiptSha256=a['rootReceiptSha256'],parentActivationCompleteSha256=a['activationCompleteSha256'],oldPriorIdentity=fixture.old,repairedPriorIdentity=fixture.repaired,incidentEvidenceSha256=fixture.esh,normalLineageSha256=sha(b'[]'),normalPriorReleaseReceiptSha256=a['rootReceiptSha256'],oldHostCodeManifestSha256=sha(canonical(host['hostCode'])),newHostCodeManifestSha256=sha(canonical(newhost['hostCode'])),oldTemplateSha256=sha(canonical(host['template']['hashes'])),guardedTemplateSha256=sha(canonical(newhost['template']['hashes'])),oldNormalCodeManifestSha256=sha(om),newNormalCodeManifestSha256=sha(nm),oldIndependentCodeManifestSha256=sha(im),newIndependentCodeManifestSha256=sha(ni),oldBaselineSha256=sha(ob),oldBuilderTreeSha=oldp['builderTreeSha'],newBuilderTreeSha=np['builderTreeSha']);fixture.p.update(fixture.req,ticket='b'*48);fixture.raw=envelope(x.site,inc.PROTOCOL,fixture.p)
    st=H('7');adapter=replace(fixture.adapter(),final_evidence=lambda *args:{'current':fixture.final,'checkpoint':fixture.newcp,'newProfileSha256':sha(nr),'newBaselineSha256':sha(nb),'newEvidenceSha256':H('8'),'physicalEvidenceSha256':st,'ready':True,'writerOpen':True,'sourceRetired':True,'releaseAuthority':False})
    rr=execute(fixture.j,adapter,fixture.raw,verify(x.site),fixture.e,fixture.esh,lambda:150,x.root.sign,verify(x.root));r=inc.root_receipt(rr,verify(x.root),fixture.raw,verify(x.site),fixture.e,fixture.esh);t=x.base/('prior-recovery-stage-'+r['ticket']);t.mkdir(mode=0o700)
    for k,v in (('owner-approval.json',fixture.raw),('root-receipt.json',rr),('new-profile.json',nr),('new-host-profile.json',nh),('new-evidence.py',ev),('new-baseline.json',nb),('old-manifest.json',om),('new-manifest.json',nm),('incident-evidence.json',fixture.eraw)):exclusive(t/k,v)
    pins={k:r[k] for k in inc.PINS-{'rootReceiptSha256'}};pins['rootReceiptSha256']=sha(rr);ack=envelope(x.site,inc.ACK,{**pins,'protocol':inc.ACK,'action':'activate-incident-epoch','approvedAt':200,'expiresAt':400})
    def common(j,ij,newcode,newicode,ack):return dict(base=x.base,code=x.code,config=x.config,new_code=newcode,inbox=x.inbox,outbox=x.out,transport_uid=uid,ibase=self.ibase,icode=self.icode,iconfig=self.icfg,new_icode=newicode,ii=self.ii,io=self.io,independent_uid=uid,ack_raw=ack,verify_site=verify(x.site),verify_root=verify(x.root),sign_root=x.root.sign,verify_current=lambda:st,verify_staged=lambda *a:True,verify_new=lambda *a:st,quiet=lambda:True,key_digest=lambda:fixture.req['unchangedKeysSha256'],clock=lambda:250,uid=uid)
    incident_root_original=rr;done=activate_incident(t,fixture.j,ij,**common(fixture.j,ij,nc,nic,ack));a=parent_chain(x.base,x.base,verify(x.site),verify(x.root),uid,installed_manifest=nm,baseline_public=x.bpub,baseline_pin=x.bpin)
    self.assertEqual(a['current'],fixture.final);self.assertEqual(reviewed_owner({'approvalEnvelope':fixture.raw.decode()},verify(x.site)),fixture.p);self.assertEqual(a['activationCompleteSha256'],sha(done))
    # The parent incident completed root installation and signed conditional
    # resume, but Site need not have accepted genesis to authenticate it.
    oldind=decode(exact(self.ibase/'enrollment.json',uid,0o400));pr=inc.completion(done,verify(x.root),ack,verify(x.site),rr,fixture.raw,fixture.e,fixture.esh)
    oldperm=envelope(independent_site,inc.RESUME,{**{k:pr[k] for k in inc.PINS},'protocol':inc.RESUME,'action':'resume-incident-epoch','approvalSha256':sha(fixture.raw),'ackSha256':sha(ack),'activationCompleteSha256':sha(done),'approvedAt':260,'expiresAt':500})
    exclusive(t/'site-resume.json',oldperm);exclusive(t/'resume.intent',canonical({'permissionSha256':sha(oldperm),'claimedAt':270,'releaseAuthority':False}));exclusive(t/'resume.complete',canonical({'permissionSha256':sha(oldperm),'timers':list((*TIMERS,*[u for u in UNIT_NAMES if u.endswith('.timer')])),'releaseAuthority':False}))
    from entry_v2 import recovered_genesis_packet
    parent_genesis=recovered_genesis_packet(x.base,np,a['profileSha256'],verify(x.site),verify(x.root),x.bpub,x.bpin,nm,lambda:oldind,uid)
    self.assertEqual(parent_genesis['kind'],'root-runtime-incident-genesis-v1');self.assertEqual(parent_genesis['current'],a['current']);self.assertEqual(parent_genesis['rootReceiptSha256'],sha(rr))
    # Code-only stage, same actual host bytes and prior, fresh signed seed.
    oldprofile=nr;oldm=nm;oldi=ni;ob=nb;newn=x.home/'repair-normal';newn.mkdir(mode=0o755);nm=x.make_manifest(newn,b'repaired normal');newi=x.home/'repair-independent';newi.mkdir(mode=0o755);ni=ibundle(newi,b'repaired independent')
    restored={**a['current'],'claimSha256':H('9'),'enrollmentSha256':H('a')};newhost={**decode(nh),'initial':restored};nh=canonical(newhost)
    runtime_body={**fixture.e,'oldProfileSha256':a['profileSha256'],'parentRootReceiptSha256':a['rootReceiptSha256'],'parentActivationCompleteSha256':a['activationCompleteSha256'],'oldPriorIdentity':a['current'],'newPriorIdentity':restored,'checkpoint':fixture.newcp,**topology(cb.nt,cb.nt,a['current'],restored)}
    runtime_raw=envelope(x.root,EV,runtime_body)
    np={**{k:v for k,v in np.items() if k!='incidentEvidenceSha256'},'recoveryProtocol':'executor-code-runtime-reconcile-v1','runtimeFenceEvidenceSha256':sha(runtime_raw),'hostProfileSha256':sha(nh),'parentRootReceiptSha256':a['rootReceiptSha256'],'parentActivationCompleteSha256':a['activationCompleteSha256'],'normalLineageSha256':sha(b'[]'),'normalPriorReleaseReceiptSha256':a['rootReceiptSha256'],'independentCodeManifestSha256':sha(ni),'builderTreeSha':R('5')};nr=canonical(np);nb=envelope(x.bk,ENROLLMENT,{**signed(ob,ENROLLMENT,verify(x.bk)),'profileSha256':sha(nr)})
    p={'oldProfileSha256':sha(oldprofile),'newProfileSha256':sha(nr),'parentRootReceiptSha256':a['rootReceiptSha256'],'parentActivationCompleteSha256':a['activationCompleteSha256'],'previousPriorIdentity':a['current'],'priorIdentity':restored,'runtimeFenceEvidenceSha256':sha(runtime_raw),'newHostProfileSha256':sha(nh),'normalLineageSha256':sha(b'[]'),'normalPriorReleaseReceiptSha256':a['rootReceiptSha256'],'oldNormalCodeManifestSha256':sha(oldm),'newNormalCodeManifestSha256':sha(nm),'oldIndependentCodeManifestSha256':sha(oldi),'newIndependentCodeManifestSha256':sha(ni),'oldBaselineSha256':sha(ob),'newBaselineSha256':sha(nb),'oldBuilderTreeSha':R('4'),'newBuilderTreeSha':R('5'),'reviewedSourceSha':R('6'),'physicalEvidenceSha256':st,'unchangedKeysSha256':fixture.req['unchangedKeysSha256'],'newEvidenceSha256':H('8'),'releaseAuthority':False};p['newEvidenceSha256']=code.evidence_digest(p,sha(nh),sha(ev));owner={**p,'protocol':code.PROTOCOL,'action':'install-reviewed-executor-code','ticket':'c'*48,'approvedAt':100,'expiresAt':400};ap=envelope(x.site,code.PROTOCOL,owner);r={**p,'protocol':code.ROOT,'kind':'root-executor-code-staged-no-release','ticket':owner['ticket'],'approvalSha256':sha(ap),'claimedAt':150,'current':p['priorIdentity']};rr=envelope(x.root,code.ROOT,r);ts=x.base/('prior-recovery-stage-'+r['ticket']);ts.mkdir(mode=0o700)
    j=Journal(x.base/'journal',uid);ij=open_epoch(self.ibase,a['profileSha256'],a['rootReceiptSha256'],sha(oldi),uid=uid,previous=sha(oldraw),activation=sha(done))
    with j.lock():
        j._write('executor-code-'+r['ticket']+'-intent.json',{'approvalSha256':sha(ap),'claimedAt':150,'physicalEvidenceSha256':st,'releaseAuthority':False},True);j._write('executor-code-'+r['ticket']+'-terminal.json',{'envelope':rr.decode(),'envelopeSha256':sha(rr),'releaseAuthority':False},True)
    for k,v in (('owner-approval.json',ap),('root-receipt.json',rr),('new-profile.json',nr),('new-host-profile.json',nh),('new-evidence.py',ev),('new-baseline.json',nb),('old-manifest.json',oldm),('new-manifest.json',nm),('runtime-fence-evidence.json',runtime_raw)):exclusive(ts/k,v)
    pins={k:r[k] for k in code.PINS-{'rootReceiptSha256'}};pins['rootReceiptSha256']=sha(rr);ack=envelope(x.site,code.ACK,{**pins,'protocol':code.ACK,'action':'activate-executor-code-epoch','approvedAt':200,'expiresAt':400})
    # Refuse malformed/foreign signed recovery before any activation intent,
    # even if a caller-provided staging callback is mistakenly permissive.
    self.assertEqual(code.verified_evidence(runtime_raw,verify(x.root),p,fixture.newcp)['newPriorIdentity'],restored)
    with self.assertRaises(Refused):code.verified_evidence(envelope(x.site,EV,runtime_body),verify(x.root),p,fixture.newcp)
    with self.assertRaises(Refused):code.verified_evidence(runtime_raw,verify(x.root),{**p,'previousPriorIdentity':restored},fixture.newcp)
    evfile=ts/'runtime-fence-evidence.json';evfile.unlink();exclusive(evfile,envelope(x.site,EV,runtime_body))
    with self.assertRaises(Refused):activate(ts,j,ij,**common(j,ij,newn,newi,ack))
    self.assertFalse((ts/'activation.intent').exists());self.assertEqual(exact(x.base/'host-profile.json',uid,0o400),canonical({**newhost,'initial':a['current']}))
    evfile.unlink();exclusive(evfile,runtime_raw)
    c=activate(ts,j,ij,**common(j,ij,newn,newi,ack));g=parent_chain(x.base,x.base,verify(x.site),verify(x.root),uid,installed_manifest=nm,baseline_public=x.bpub,baseline_pin=x.bpin)
    self.assertEqual(g['current'],restored);self.assertEqual(g['depth'],a['depth']+1);self.assertEqual(exact(x.base/'host-profile.json',uid,0o400),nh);self.assertEqual(g['rootReceiptSha256'],sha(rr));self.assertEqual(reviewed_owner({'approvalEnvelope':ap.decode()},verify(x.site)),owner)
    ind=decode(exact(self.ibase/'enrollment.json',uid,0o400));self.assertEqual(ind['sitePin'],site_pin);perm=envelope(independent_site,code.RESUME,{**pins,'protocol':code.RESUME,'action':'resume-executor-code-epoch','approvalSha256':sha(ap),'ackSha256':sha(ack),'activationCompleteSha256':sha(c),'approvedAt':260,'expiresAt':500})
    with self.assertRaises(FileNotFoundError):require_resumed(x.base,np,verify(x.site),verify(x.root),ind,uid)
    exclusive(ts/'site-resume.json',perm);exclusive(ts/'resume.intent',canonical({'permissionSha256':sha(perm),'claimedAt':270,'releaseAuthority':False}));exclusive(ts/'resume.complete',canonical({'permissionSha256':sha(perm),'timers':list((*TIMERS,*[u for u in UNIT_NAMES if u.endswith('.timer')])),'releaseAuthority':False}));self.assertTrue(require_resumed(x.base,np,verify(x.site),verify(x.root),ind,uid))
    # Actual production entry helper independently verifies complete archive,
    # signed resume and precise profile before constructing mapped genesis.
    from entry_v2 import recovered_genesis_packet
    genesis=recovered_genesis_packet(x.base,np,g['profileSha256'],verify(x.site),verify(x.root),x.bpub,x.bpin,nm,lambda:ind,uid)
    self.assertEqual(genesis,{'kind':'root-executor-code-runtime-reconcile-genesis-v1','profileSha256':g['profileSha256'],'rootReceiptSha256':sha(rr),'activationCompleteSha256':sha(c),'previousProfileSha256':a['profileSha256'],'previousRootReceiptSha256':a['rootReceiptSha256'],'current':restored,'independentCodeManifestSha256':sha(ni),'runtimeFenceEvidenceSha256':sha(runtime_raw),'releaseAuthority':False})
    # Exercise the actual independent web cycle after extracting the
    # owner source from its genuine signed new code-only record. Empty
    # mailbox must emit an authenticated heartbeat and nothing mutating.
    from independent_recovery_web_v1 import cycle as web_cycle
    from independent_recovery_v1 import Enrollment
    from independent_recovery_machine_v1 import parse
    from unittest.mock import Mock
    independent_key=Ed25519PrivateKey.generate();newj=open_epoch(self.ibase,g['profileSha256'],sha(rr),sha(ni),uid=uid,previous=sha(oldprofile),activation=sha(c));nj=Journal(x.base/'journal',uid)
    owner=reviewed_owner({'approvalEnvelope':ap.decode()},verify(x.site));en=Enrollment(g['profileSha256'],sha(rr),sha(ni));no_action=Mock(side_effect=AssertionError('no action before owner ticket'))
    web_cycle(newj,nj,en,verify(independent_site),independent_key,verify(independent_key),no_action,None,self.ii,self.io,transport_uid=uid,owner_uid=uid,clock=lambda:270,normal_profile=g['profileSha256'],normal_manifest=sha(nm),normal_builder=np['builderTreeSha'],normal_source=owner['reviewedSourceSha'],parent_activation=sha(c),normal_site=verify(x.site),normal_root=verify(x.root),review_call=no_action,stage_call=no_action,activate_call=no_action,resume_adapter=no_action)
    hb=parse('heartbeat-root',(self.io/'heartbeat-root.json').read_bytes(),270,verify(independent_key));self.assertEqual(hb['profileSha256'],g['profileSha256']);self.assertEqual(hb['parentRootReceiptSha256'],sha(rr));no_action.assert_not_called()
    # Coherent upgrade follows the actual code-reconciled epoch with a
    # preserved late candidate failure, manual prior frozen identity and
    # a distinct root-signed prepared/start/READY/ACK/resume chain.
    import coherent_frozen_transition_v2 as cf
    from coherent_frozen_host_upgrade_v2 import EVIDENCE as CFE,PROTOCOL as CFP,FLAGS,REQUEST
    from coherent_frozen_activation_v2 import activate as activate_coherent
    from coherent_frozen_resume_guard_v2 import require_resumed as coherent_resumed
    cj=Journal(x.base/'journal',uid);jroot=g;old_profile=exact(x.base/'profile.json',uid,0o400);oldhc=decode(exact(x.base/'host-profile.json',uid,0o400));old_baseline=exact(x.base/'public-baseline.json',uid,0o400)
    normal=NormalLineage();normal.b=x.base;normal.j=cj;normal.key=x.bk;normal.pub=x.bpub;normal.pin=x.bpin;normal.profile=g['profileSha256'];normal.anchor=g;normal.current=live();normal.current['identity']=g['current'];normal.raw=old_baseline;normal.baseline=signed(old_baseline,ENROLLMENT,verify(x.bk))
    failed=normal.fail();failed['phase']='candidate_readmitted';failed['receipts']=[{'phase':k,'sha256':H('a')} for k in ('preflight','backup_verified','writer_drained','checkpoint_verified')]
    candidate={'stage':'proved','releaseAuthority':False,'proofTicket':'d'*48}
    with cj.lock():cj._write('active.json',failed);cj._write('candidate-pipeline-active.json',candidate,True)
    frozen={**g['current'],'claimSha256':H('1'),'enrollmentSha256':H('2')};fresh={**g['current'],'claimSha256':H('3'),'enrollmentSha256':H('4')};cticket='e'*48
    cn=x.home/'coherent-normal-next';cn.mkdir(mode=0o755);cm=x.make_manifest(cn,b'coherent normal fixture');ci=x.home/'coherent-independent-next';ci.mkdir(mode=0o755);cim=ibundle(ci,b'coherent independent fixture')
    cnewhost={**oldhc,'initial':fresh,'initialStage':'release-'+H('5'),'initialStatus':'NODE_SUCCESSOR_READMITTED_NO_RELEASE','initialExporterSha256':H('6'),'hostCode':{'physical_topology.py':H('7')},'template':{'hashes':{'controller.py':H('8')}}};chc=canonical(cnewhost);cev=b'coherent fixture evidence'
    ce={'protocol':CFE,'kind':'root-exact-frozen-prior-no-release','profileSha256':g['profileSha256'],'parentRootReceiptSha256':g['rootReceiptSha256'],'parentActivationCompleteSha256':g['activationCompleteSha256'],'independentCodeManifestSha256':sha(ni),'storageContinuitySha256':H('9'),'failedReleaseTicket':failed['ticket'],'candidateProofSha256':sha(canonical(candidate)),'failedReleaseSha256':sha(canonical(failed)),'failedPlanSha256':failed['planSha256'],'previousIdentity':g['current'],'frozenIdentity':frozen,'hostBootSha256':H('a'),'checkpointFloor':fixture.newcp,'observedAt':100,'releaseAuthority':False,**{k:True for k in FLAGS}}
    ceraw=envelope(x.root,CFE,ce)
    crv={'oldCode':oldhc['hostCode'],'newCode':cnewhost['hostCode'],'oldTemplates':oldhc['template']['hashes'],'newTemplates':cnewhost['template']['hashes'],'releaseAuthority':False}
    cnp={**{k:v for k,v in np.items() if k not in ('runtimeFenceEvidenceSha256','normalLineageSha256','normalPriorReleaseReceiptSha256')},'recoveryProtocol':'coherent-frozen-host-upgrade-v2','parentRootReceiptSha256':g['rootReceiptSha256'],'parentActivationCompleteSha256':g['activationCompleteSha256'],'frozenEvidenceSha256':sha(ceraw),'independentCodeManifestSha256':sha(cim),'hostProfileSha256':sha(chc),'evidenceSha256':sha(cev),'builderTreeSha':R('7')};cnr=canonical(cnp);cnb=envelope(x.bk,ENROLLMENT,{**signed(old_baseline,ENROLLMENT,verify(x.bk)),'profileSha256':sha(cnr)})
    cop={k:ce[k] for k in ce if k in REQUEST and k not in ('protocol','releaseAuthority')}
    cop.update(protocol=CFP,action='install-reviewed-coherent-host-code-frozen-only',ticket=cticket,frozenEvidenceSha256=sha(ceraw),oldHostCodeManifestSha256=sha(canonical(crv['oldCode'])),newHostCodeManifestSha256=sha(canonical(crv['newCode'])),oldTemplateSha256=sha(canonical(crv['oldTemplates'])),newTemplateSha256=sha(canonical(crv['newTemplates'])),oldNormalCodeManifestSha256=sha(nm),newNormalCodeManifestSha256=sha(cm),newIndependentCodeManifestSha256=sha(cim),oldBaselineSha256=sha(old_baseline),oldBuilderTreeSha=np['builderTreeSha'],unchangedKeysSha256=fixture.req['unchangedKeysSha256'],reviewedSourceSha=R('8'),reviewedBuilderTreeSha=R('7'),approvedAt=120,expiresAt=400,releaseAuthority=False)
    coa=envelope(x.site,CFP,cop)
    phys=x.base/('coherent-frozen-upgrade-'+cticket);phys.mkdir(mode=0o700)
    mf={n:('fixture-'+n).encode() for n in ('intent.json','complete.json','native-checkpoint.intent','native-checkpoint.json','old-stage-revocation.intent','recovery-statement.json','old-claim.json','new-claim.json','old-topology.json','rotate.intent','readmitted.json')}
    for n,vv in mf.items():exclusive(phys/n,vv)
    maint={'readmission':{'current':fresh,'checkpoint':fixture.newcp},'files':{n:sha(vv) for n,vv in mf.items()},'releaseAuthority':False}
    phases=[{'phase':n,'current':fresh,'checkpoint':fixture.newcp,'releaseAuthority':False} for n in ('frozen','prior-ready','telemetry')]
    cpb={**{k:cop[k] for k in REQUEST-{'protocol','action','approvedAt','expiresAt'}},'protocol':cf.PREPARED,'kind':'root-coherent-prior-readmitted-frozen-no-release','approvalSha256':sha(coa),'claimedAt':150,'oldProfileSha256':g['profileSha256'],'current':fresh,'checkpoint':fixture.newcp,'stage':cnewhost['initialStage'],'startSha256':H('a'),'releaseProofSha256':H('b'),'controllerSha256':H('c'),'sealSha256':H('d'),'maintenanceEvidenceSha256':sha(canonical(maint)),'newProfileSha256':sha(cnr),'newBaselineSha256':sha(cnb),'newHostProfileSha256':sha(chc),'newEvidenceCodeSha256':sha(cev),'newExporterSha256':cnewhost['initialExporterSha256']};cpr=envelope(x.root,cf.PREPARED,cpb)
    csb={'protocol':cf.START,'action':'start-exact-frozen-prior-only','ticket':cticket,'preparedReceiptSha256':sha(cpr),'oldProfileSha256':g['profileSha256'],'newProfileSha256':sha(cnr),'claimSha256':fresh['claimSha256'],'enrollmentSha256':fresh['enrollmentSha256'],'stage':cpb['stage'],'startSha256':cpb['startSha256'],'releaseProofSha256':cpb['releaseProofSha256'],'approvedAt':160,'expiresAt':400,'releaseAuthority':False};csr=envelope(x.site,cf.START,csb)
    if self.repair_mode:
        old_stage=x.base/('prior-recovery-stage-'+cticket);old_stage.mkdir(mode=0o700)
        for k,vv in (('owner-approval.json',coa),('frozen-evidence.json',ceraw),('review.json',canonical(crv)),('prepared-receipt.json',cpr),('start-approval.json',csr),('new-host-profile.json',chc)):exclusive(old_stage/k,vv)
        old_intent=canonical({'approvalSha256':sha(csr),'preparedReceiptSha256':sha(cpr),'claimedAt':170,'releaseAuthority':False})
        exclusive(old_stage/'start.intent',old_intent);exclusive(old_stage/'frozen.intent',canonical({'phase':'frozen','identity':fresh,'releaseAuthority':False}))
        log=b'ACTIVE_TOPOLOGY_AND_KERNEL_PASS\nSTEADY_CONTROLLER_FENCED_NO_RELEASE\nFROZEN_START_REFUSED_PRESERVED ValueError\n';exclusive(phys/'start-frozen.log',log,0o600)
        supersession={'supersededTicket':cticket,'supersededPreparedReceiptSha256':sha(cpr),'supersededStartApprovalSha256':sha(csr),'supersededStartIntentSha256':sha(old_intent),'supersededStartLogSha256':sha(log),'supersededProfileSha256':sha(cnr)}
        with cj.lock():cj._write('coherent-frozen-'+cticket+'-prepared.json',{'envelope':cpr.decode(),'envelopeSha256':sha(cpr),'releaseAuthority':False},True)
        import coherent_frozen_repair_transition_v1 as cf
        from coherent_frozen_repair_v1 import EVIDENCE as CFE,PROTOCOL as CFP,REQUEST
        from coherent_frozen_repair_activation_v1 import activate as activate_coherent
        from coherent_frozen_repair_resume_guard_v1 import require_resumed as coherent_resumed
        superseded_current=fresh;frozen=fresh;fresh={**g['current'],'claimSha256':H('6'),'enrollmentSha256':H('7')};cticket='f'*48
        ce={**ce,**supersession,'protocol':CFE,'frozenIdentity':frozen,'observedAt':180};ceraw=envelope(x.root,CFE,ce)
        cnewhost={**cnewhost,'initial':fresh,'initialStage':'release-'+H('8'),'initialExporterSha256':H('9'),'hostCode':{'physical_topology.py':H('a')},'template':{'hashes':{'controller.py':H('b')}}}
        crv={'oldCode':decode(chc)['hostCode'],'newCode':cnewhost['hostCode'],'oldTemplates':decode(chc)['template']['hashes'],'newTemplates':cnewhost['template']['hashes'],'releaseAuthority':False}
        chc=canonical(cnewhost);cnp={**cnp,'recoveryProtocol':'coherent-frozen-repair-v1','frozenEvidenceSha256':sha(ceraw),'hostProfileSha256':sha(chc),'builderTreeSha':R('6')};cnr=canonical(cnp);cnb=envelope(x.bk,ENROLLMENT,{**signed(old_baseline,ENROLLMENT,verify(x.bk)),'profileSha256':sha(cnr)})
        cop={**cop,**supersession,'protocol':CFP,'ticket':cticket,'frozenIdentity':frozen,'frozenEvidenceSha256':sha(ceraw),'oldHostCodeManifestSha256':sha(canonical(crv['oldCode'])),'newHostCodeManifestSha256':sha(canonical(crv['newCode'])),'oldTemplateSha256':sha(canonical(crv['oldTemplates'])),'newTemplateSha256':sha(canonical(crv['newTemplates'])),'reviewedBuilderTreeSha':R('6'),'approvedAt':181,'expiresAt':400};coa=envelope(x.site,CFP,cop)
        phys=x.base/('coherent-frozen-repair-'+cticket);phys.mkdir(mode=0o700)
        for n,vv in mf.items():exclusive(phys/n,vv)
        maint={'readmission':{'current':fresh,'checkpoint':fixture.newcp},'files':{n:sha(vv) for n,vv in mf.items()},'releaseAuthority':False}
        phases=[{'phase':n,'current':fresh,'checkpoint':fixture.newcp,'releaseAuthority':False} for n in ('frozen','prior-ready','telemetry')]
        cpb={**cpb,**{k:cop[k] for k in REQUEST-{'protocol','action','approvedAt','expiresAt'}},'protocol':cf.PREPARED,'approvalSha256':sha(coa),'claimedAt':185,'current':fresh,'stage':cnewhost['initialStage'],'maintenanceEvidenceSha256':sha(canonical(maint)),'newProfileSha256':sha(cnr),'newBaselineSha256':sha(cnb),'newHostProfileSha256':sha(chc),'newExporterSha256':cnewhost['initialExporterSha256']};cpr=envelope(x.root,cf.PREPARED,cpb)
        csb={**csb,'protocol':cf.START,'ticket':cticket,'preparedReceiptSha256':sha(cpr),'newProfileSha256':sha(cnr),'claimSha256':fresh['claimSha256'],'enrollmentSha256':fresh['enrollmentSha256'],'stage':cpb['stage'],'approvedAt':190};csr=envelope(x.site,cf.START,csb)
    cr={**cpb,'protocol':cf.READY,'kind':'root-coherent-prior-ready-no-candidate','preparedReceiptSha256':sha(cpr),'startApprovalSha256':sha(csr),'startClaimedAt':195 if self.repair_mode else 170,'readyEvidenceSha256':sha(canonical(phases)),'physicalEvidenceSha256':st,'ready':True,'writerOpen':True,'sourceRetired':True,'telemetryReady':True};crr=envelope(x.root,cf.READY,cr)
    cs=x.base/('prior-recovery-stage-'+cticket);cs.mkdir(mode=0o700)
    for k,vv in (('owner-approval.json',coa),('root-receipt.json',crr),('new-profile.json',cnr),('new-host-profile.json',chc),('new-evidence.py',cev),('new-baseline.json',cnb),('old-manifest.json',nm),('new-manifest.json',cm),('frozen-evidence.json',ceraw),('review.json',canonical(crv)),('prepared-receipt.json',cpr),('start-approval.json',csr)):exclusive(cs/k,vv)
    exclusive(cs/'maintenance-evidence.json',canonical(maint))
    for qphase in phases:exclusive(cs/(qphase['phase']+'.complete'),canonical(qphase))
    with cj.lock():cj._write(('coherent-frozen-repair-' if self.repair_mode else 'coherent-frozen-')+cticket+'-ready.json',{'envelope':crr.decode(),'envelopeSha256':sha(crr),'releaseAuthority':False},True)
    ca=envelope(x.site,cf.ACK,{**cf.pins(cr),'protocol':cf.ACK,'action':'activate-coherent-prior-epoch','readyReceiptSha256':sha(crr),'approvedAt':200,'expiresAt':400})
    cdone=activate_coherent(cs,cj,newj,**common(cj,newj,cn,ci,ca))
    gg=parent_chain(x.base,x.base,verify(x.site),verify(x.root),uid,installed_manifest=cm,baseline_public=x.bpub,baseline_pin=x.bpin)
    self.assertEqual(gg['current'],fresh);self.assertEqual(gg['depth'],g['depth']+1);self.assertEqual(exact(cs/'old-epoch'/'journal'/'active.json',uid,0o600),canonical(failed));self.assertEqual(reviewed_owner({'approvalEnvelope':coa.decode()},verify(x.site)),cop)
    ind=decode(exact(self.ibase/'enrollment.json',uid,0o400));self.assertEqual(ind['parentRootReceiptSha256'],sha(crr))
    with self.assertRaises(FileNotFoundError):recovered_genesis_packet(x.base,cnp,gg['profileSha256'],verify(x.site),verify(x.root),x.bpub,x.bpin,cm,lambda:ind,uid)
    cp=envelope(independent_site,cf.RESUME,{**cf.pins(cr),'protocol':cf.RESUME,'action':'resume-coherent-prior-epoch','readyReceiptSha256':sha(crr),'activationCompleteSha256':sha(cdone),'approvedAt':260,'expiresAt':500})
    exclusive(cs/'site-resume.json',cp);exclusive(cs/'resume.intent',canonical({'permissionSha256':sha(cp),'claimedAt':270,'releaseAuthority':False}));exclusive(cs/'resume.complete',canonical({'permissionSha256':sha(cp),'timers':list((*TIMERS,*[u for u in UNIT_NAMES if u.endswith('.timer')])),'releaseAuthority':False}))
    self.assertTrue(coherent_resumed(x.base,cnp,verify(x.site),verify(x.root),ind,uid));gen=recovered_genesis_packet(x.base,cnp,gg['profileSha256'],verify(x.site),verify(x.root),x.bpub,x.bpin,cm,lambda:ind,uid)
    self.assertEqual(gen['kind'],'root-coherent-frozen-repair-genesis-v1' if self.repair_mode else 'root-coherent-frozen-host-genesis-v2');self.assertEqual(gen['current'],fresh);self.assertEqual(gen['failedReleaseSha256'],sha(canonical(failed)))
    # Future genuine normal release may follow the new authenticated prior.
    g=gg;rr=crr;nb=cnb
    if self.repair_mode:
        # Verify actual signed archived repair and normal genesis with the
        # authenticated normal-only code inventory (no independent-only modules
        # or test checkout available to this isolated interpreter).
        import tempfile
        from test_normal_manifest_receipt_closure_v1 import materialize,child
        with tempfile.TemporaryDirectory() as tmp:
            isolated=materialize(tmp)
            ss,sp=pub(x.site);rs,rp=pub(x.root)
            script="""import pathlib,sys,os
d=pathlib.Path(sys.argv[1]);sys.path.insert(0,str(d))
from plan_contract import decode,pinned_ed25519_verifier,sha
from entry_v2 import recovered_genesis_packet
from repeated_recovery_archive_v3 import parent_chain
b=pathlib.Path(sys.argv[2]);m=pathlib.Path(sys.argv[3]).read_bytes();ind=pathlib.Path(sys.argv[4]);vs=pinned_ed25519_verifier(sys.argv[5],sys.argv[6]);vr=pinned_ed25519_verifier(sys.argv[7],sys.argv[8]);bp,bpin=sys.argv[9:11]
p=decode((b/"profile.json").read_bytes());a=parent_chain(b,b,vs,vr,os.getuid(),full=False,installed_manifest=m,baseline_public=bp,baseline_pin=bpin)
g=recovered_genesis_packet(b,p,sha((b/"profile.json").read_bytes()),vs,vr,bp,bpin,m,lambda:decode(ind.read_bytes()),os.getuid())
assert a["rootReceiptSha256"]==g["rootReceiptSha256"]==sys.argv[11]
assert g["kind"]=="root-coherent-frozen-repair-genesis-v1"
assert "independent_recovery_restore_v1" not in sys.modules and "coherent_frozen_runtime_v2" not in sys.modules
print("NORMAL_ONLY_AUTHENTIC_REPAIR_LINEAGE_AND_GENESIS_PASS")
"""
            result=child(isolated,script,x.base,x.code/"manifest.json",self.ibase/"enrollment.json",ss,sp,rs,rp,x.bpub,x.bpin,sha(crr))
            self.assertEqual(result.returncode,0,result.stderr);self.assertIn("NORMAL_ONLY_AUTHENTIC_REPAIR_LINEAGE_AND_GENESIS_PASS",result.stdout)
        if getattr(self,'emergency_mode',False):
            self.emergency_transition(x,gg,cnp,cm,cim,cnb,crr,cdone,cs,independent_site,common);return
        # A code-only repair correction may follow the actually authenticated
        # and resumed coherent repair epoch without changing any holder.
        import executor_code_transition_v1 as post
        from executor_code_activation_v1 import activate as post_activate
        from executor_code_resume_guard_v1 import require_resumed as post_resumed
        oldj=Journal(x.base/"journal",uid)
        oldij=open_epoch(self.ibase,gg["profileSha256"],sha(crr),sha(cim),uid=uid,previous=sha(old_profile),activation=sha(cdone))
        pc=x.home/"post-repair-code";pc.mkdir(mode=0o755);pm=x.make_manifest(pc,b"post repair normal")
        pi=x.home/"post-repair-icode";pi.mkdir(mode=0o755);pim=ibundle(pi,b"post repair independent")
        pp={**{k:v for k,v in cnp.items() if k!="frozenEvidenceSha256"},"recoveryProtocol":"executor-code-v1","parentRootReceiptSha256":sha(crr),"parentActivationCompleteSha256":sha(cdone),"normalLineageSha256":sha(b"[]"),"normalPriorReleaseReceiptSha256":sha(crr),"independentCodeManifestSha256":sha(pim),"builderTreeSha":R("9")}
        ppr=canonical(pp);pnb=envelope(x.bk,ENROLLMENT,{**signed(cnb,ENROLLMENT,verify(x.bk)),"profileSha256":sha(ppr)})
        req={"oldProfileSha256":gg["profileSha256"],"newProfileSha256":sha(ppr),"parentRootReceiptSha256":sha(crr),"parentActivationCompleteSha256":sha(cdone),"priorIdentity":fresh,"normalLineageSha256":sha(b"[]"),"normalPriorReleaseReceiptSha256":sha(crr),"oldNormalCodeManifestSha256":sha(cm),"newNormalCodeManifestSha256":sha(pm),"oldIndependentCodeManifestSha256":sha(cim),"newIndependentCodeManifestSha256":sha(pim),"oldBaselineSha256":sha(cnb),"newBaselineSha256":sha(pnb),"oldBuilderTreeSha":cnp["builderTreeSha"],"newBuilderTreeSha":pp["builderTreeSha"],"reviewedSourceSha":R("a"),"physicalEvidenceSha256":st,"unchangedKeysSha256":fixture.req["unchangedKeysSha256"],"releaseAuthority":False}
        req["newEvidenceSha256"]=post.evidence_digest(req,sha(chc),sha(cev))
        po={**req,"protocol":post.PROTOCOL,"action":"install-reviewed-executor-code","ticket":"0"*48,"approvedAt":100,"expiresAt":400};poraw=envelope(x.site,post.PROTOCOL,po)
        proot={**req,"protocol":post.ROOT,"kind":"root-executor-code-staged-no-release","ticket":po["ticket"],"approvalSha256":sha(poraw),"claimedAt":150,"current":fresh};prr=envelope(x.root,post.ROOT,proot)
        ps=x.base/("prior-recovery-stage-"+po["ticket"]);ps.mkdir(mode=0o700)
        for k,vv in (("owner-approval.json",poraw),("root-receipt.json",prr),("new-profile.json",ppr),("new-host-profile.json",chc),("new-evidence.py",cev),("new-baseline.json",pnb),("old-manifest.json",cm),("new-manifest.json",pm)):exclusive(ps/k,vv)
        with oldj.lock():
            oldj._write("executor-code-"+po["ticket"]+"-intent.json",{"approvalSha256":sha(poraw),"claimedAt":150,"physicalEvidenceSha256":st,"releaseAuthority":False},True)
            oldj._write("executor-code-"+po["ticket"]+"-terminal.json",{"envelope":prr.decode(),"envelopeSha256":sha(prr),"releaseAuthority":False},True)
        pins={k:proot[k] for k in post.PINS-{"rootReceiptSha256"}};pins["rootReceiptSha256"]=sha(prr)
        pa=envelope(x.site,post.ACK,{**pins,"protocol":post.ACK,"action":"activate-executor-code-epoch","approvedAt":200,"expiresAt":400})
        pdone=post_activate(ps,oldj,oldij,**common(oldj,oldij,pc,pi,pa))
        g=parent_chain(x.base,x.base,verify(x.site),verify(x.root),uid,installed_manifest=pm,baseline_public=x.bpub,baseline_pin=x.bpin)
        self.assertEqual(g["current"],fresh);self.assertEqual(g["depth"],gg["depth"]+1);self.assertEqual(exact(x.base/"host-profile.json",uid,0o400),chc);self.assertEqual(exact(cs/"root-receipt.json",uid,0o400),crr)
        pind=decode(exact(self.ibase/"enrollment.json",uid,0o400))
        with self.assertRaises(FileNotFoundError):recovered_genesis_packet(x.base,pp,g["profileSha256"],verify(x.site),verify(x.root),x.bpub,x.bpin,pm,lambda:pind,uid)
        pres=envelope(independent_site,post.RESUME,{**pins,"protocol":post.RESUME,"action":"resume-executor-code-epoch","approvalSha256":sha(poraw),"ackSha256":sha(pa),"activationCompleteSha256":sha(pdone),"approvedAt":260,"expiresAt":500})
        exclusive(ps/"site-resume.json",pres);exclusive(ps/"resume.intent",canonical({"permissionSha256":sha(pres),"claimedAt":270,"releaseAuthority":False}));exclusive(ps/"resume.complete",canonical({"permissionSha256":sha(pres),"timers":list((*TIMERS,*[u for u in UNIT_NAMES if u.endswith(".timer")])),"releaseAuthority":False}))
        self.assertTrue(post_resumed(x.base,pp,verify(x.site),verify(x.root),pind,uid));gen=recovered_genesis_packet(x.base,pp,g["profileSha256"],verify(x.site),verify(x.root),x.bpub,x.bpin,pm,lambda:pind,uid);self.assertEqual(gen["kind"],"root-executor-code-genesis-v1");self.assertEqual(gen["current"],fresh)
        rr=prr;nb=pnb
    normal=NormalLineage();normal.b=x.base;normal.j=Journal(x.base/'journal',uid);normal.key=x.bk;normal.pub=x.bpub;normal.pin=x.bpin;normal.profile=g['profileSha256'];normal.anchor=g;normal.current=live();normal.current['identity']=g['current'];normal.raw=nb;normal.baseline=signed(nb,ENROLLMENT,verify(x.bk));normal.append(2);failed=normal.fail();lineage=normal.run_chain(failed);self.assertEqual(len(lineage['edges']),1);self.assertEqual(lineage['edges'][0]['previousReceiptSha256'],sha(rr));self.assertEqual(exact(x.base/'journal'/'active.json',uid,0o600),canonical(failed));self.assertEqual(exact(t/'root-receipt.json',uid,0o400),incident_root_original)

class RepairCodeArchive(ReconcileCodeArchive):
 repair_mode=True
