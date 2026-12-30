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
    normal=NormalLineage();normal.b=x.base;normal.j=Journal(x.base/'journal',uid);normal.key=x.bk;normal.pub=x.bpub;normal.pin=x.bpin;normal.profile=g['profileSha256'];normal.anchor=g;normal.current=live();normal.current['identity']=g['current'];normal.raw=nb;normal.baseline=signed(nb,ENROLLMENT,verify(x.bk));normal.append(2);failed=normal.fail();lineage=normal.run_chain(failed);self.assertEqual(len(lineage['edges']),1);self.assertEqual(lineage['edges'][0]['previousReceiptSha256'],sha(rr));self.assertEqual(exact(x.base/'journal'/'active.json',uid,0o600),canonical(failed));self.assertEqual(exact(t/'root-receipt.json',uid,0o400),incident_root_original)
