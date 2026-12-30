"""Fixed owner-run initial reviewed incident transition. No keys provisioned.
The operational adapter only handles the verified archived same-boot incident
and exact guarded collector upgrade. Future automated fault recognition and
cold recovery require separately reviewed typed adapters; this is not a
remote shell or generic incident restart. No invocation at import time.
"""
import os,pathlib,pwd,time,subprocess,sys,re
from plan_contract import canonical,decode,require,sha,matches,HEX40,HEX64,TICKET,pinned_ed25519_verifier
from candidate_builder import exclusive,sync
from prior_restore_activation_v2 import exact,manifest,stage_files
from phase_journal import Journal
from repeated_recovery_entry_v3 import read,key,pub,verifier,get_source,tree_at,slot_reader
from repeated_recovery_archive_v3 import parent_chain
from recovery_bootstrap_entry_v4 import current,stable,write_code
from prior_restore_host_v2 import require_idle,TIMERS,SERVICES,module_from
from recovery_bootstrap_installer_v4 import BASE as IB,CODE as IC,CONFIG as IP,IN as II,OUT as IO,UNIT_NAMES,UNITS,verify_bundle,public
from entry_v2 import BASE,CODE,CONFIG,IN,OUT
from normal_release_lineage_v4 import verify_chain
from independent_epoch_journal_v1 import open_epoch
from github_node_pack_v2 import ENROLLMENT,verify_enrollment
from github_node_provenance_v2 import WORKFLOW,BUILDER_PATH
from baseline_rotation_v2 import _signed
from runtime_incident_host_v1 import observe
from runtime_incident_evidence_v1 import PROTOCOL as EV_DOMAIN,validate as validate_incident
from runtime_incident_transition_v1 import PROTOCOL,ROOT,REQUEST,approval,request,sign,root_receipt,completion,resume
from guarded_runtime_adapter_v1 import FixedRuntime,reviewed_guard,RUNTIME_PATH
from guarded_controller_maintenance_v1 import TEMPLATES
from runtime_incident_execution_v1 import execute
from runtime_incident_activation_v1 import activate
from machine_v2 import envelope
PATH='/'.join(BUILDER_PATH)+'/'
CHANGE={'entry_v2.py','root_service_v2.py','machine_v2.py','transport_v2.py','repeated_recovery_archive_v3.py','prior_restore_relay_v2.py','normal_prior_restore_entry_v4.py','normal_prior_restore_v4.py','repeated_recovery_entry_v3.py','repeated_recovery_v3.py','healthy_checkpoint_entry_v5.py','healthy_checkpoint_v5.py','healthy_checkpoint_activation_v5.py','prior_restore_activation_v2.py'}
INDEPENDENT_CHANGE={'independent_recovery_entry_v1.py'}
ADD={'runtime_incident_evidence_v1.py','runtime_incident_transition_v1.py','runtime_incident_host_v1.py','guarded_controller_maintenance_v1.py','guarded_runtime_adapter_v1.py','runtime_incident_execution_v1.py','runtime_incident_activation_v1.py','runtime_incident_entry_v1.py','runtime_incident_phase_v1.py','runtime_incident_resume_guard_v1.py','topology_guard_wiring.py','admitted_host_v2.py'}

def clock():return int(time.time())
def folder(q):require(matches(HEX64,q),'incident-review-digest');return BASE/('incident-review-'+q)
def codefolder(q):return CODE.with_name(CODE.name+'-incident-'+q)
def icodefolder(q):return IC.with_name(IC.name+'-incident-'+q)
def stagefolder(t):require(matches(TICKET,t),'incident-ticket');return BASE/('prior-recovery-stage-'+t)

def keys_digest(old,root,bpin):
    from cryptography.hazmat.primitives.serialization import load_der_private_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    i=decode(read(IB/'identity-public.json'));e=decode(read(IB/'enrollment.json'));require(e['normalRootPin']==pub(root)[1],'incident-normal-root-key')
    for file,role in (('root-signing.der','Root'),('transport-signing.der','Transport')):
        k=load_der_private_key(read(IB/'identity'/file,0o600,256),None);require(isinstance(k,Ed25519PrivateKey) and public(k)==(i['independent'+role+'SPKI'],i['independent'+role+'KeySha256']),'incident-independent-key-pin')
    normal_transport=load_der_private_key(read(BASE/'identity'/'transport-signing.der',0o600,256),None);require(isinstance(normal_transport,Ed25519PrivateKey),'incident-normal-transport-key')
    pinned_ed25519_verifier(e['siteSPKI'],e['sitePin'])
    return sha(canonical({'normalRootKeySha256':pub(root)[1],'normalTransportKeySha256':pub(normal_transport)[1],'normalSiteKeySha256':old['siteKeySha256'],'baselineKeySha256':bpin,'independentRootKeySha256':i['independentRootKeySha256'],'independentTransportKeySha256':i['independentTransportKeySha256'],'independentSiteKeySha256':e['sitePin']}))

def quiet(h):
    require_idle(h)
    for u in UNIT_NAMES:
        row=dict(x.split('=',1) for x in h.call(['/usr/bin/systemctl','show',u,'-p','ActiveState','-p','SubState','-p','MainPID']).decode().splitlines())
        if u.endswith('.timer'):require(row['ActiveState']=='inactive' and row['SubState']=='dead','incident-independent-timer-active')
        else:require(row['MainPID']=='0' and (row['ActiveState'],row['SubState']) in {('inactive','dead'),('failed','failed')},'incident-independent-service-active')
    jobs=h.call(['/usr/bin/systemctl','list-jobs','--no-legend','--no-pager']).decode().splitlines();require(not any(u in line.split() for u in (*TIMERS,*SERVICES,*UNIT_NAMES) for line in jobs) and not any(IN.iterdir()) and not any(II.iterdir()),'incident-pending-executor');return True

def parent_checkpoint(a,l,vs,root):
    if l['lastCheckpoint'] is not None:return l['lastCheckpoint']
    # Initial actual V4-cold bootstrap archived a prior native checkpoint.
    # Verify signed exact receipt bytes, not a guessed minimum basis.
    from recovery_bootstrap_cold_v4 import ROOT_PROTOCOL
    from cold_bootstrap_evidence_v4 import verify_envelope
    from prior_restore_reconciliation_v2 import signed
    g=decode(read(BASE/'prior-recovery.json'));r=signed(g['rootReceiptEnvelope'].encode(),ROOT_PROTOCOL,verifier(root));t=stagefolder(r['ticket']);raw=read(t/'cold-evidence.json');ev=verify_envelope(raw,verifier(root),{'profileSha256':r['oldProfileSha256'],'rootReceiptSha256':r['parentRootReceiptSha256'],'activationCompleteSha256':r['parentActivationCompleteSha256'],'current':r['previousPriorIdentity']},r['oldProfileSha256'],r['priorIdentity'])
    n=read(BASE/'prior-0245-all-stopped-recovery-v1'/'native-checkpoint.json');d=decode(n);require(sha(n)==ev['nativeCheckpointReceiptSha256'] and d['checkpoint']['basis']==ev['checkpointBasis'] and r['priorIdentity']==a['current'],'incident-parent-native-proof');return d['checkpoint']

def source_bundle(h,source,om,im):
    api=h.github();tree=tree_at(api,source);oldn=decode(om)['files'];oldi=decode(im)['files'];require(CHANGE<=set(oldn) and set(oldn)<=set(oldi) and INDEPENDENT_CHANGE<=set(oldi)-set(oldn),'incident-code-old-scope')
    # Exact source parity for all unchanged code. A future reviewed change
    # needs an explicit scope extension rather than accepting drift.
    normal={};indep={};new_names=set(oldn)|ADD
    for n in new_names|set(oldi):
        path=RUNTIME_PATH+n if n=='topology_guard_wiring.py' else PATH+n
        b=get_source(api,source,path)
        if n in oldn and n not in CHANGE:require(sha(b)==oldn[n],'incident-normal-unchanged-source-'+n.removesuffix('.py').replace('_','-'))
        if n in oldi and n not in CHANGE|INDEPENDENT_CHANGE:require(sha(b)==oldi[n],'incident-independent-unchanged-source-'+n.removesuffix('.py').replace('_','-'))
        if n in new_names:normal[n]=b
        indep[n]=b
    nm=canonical({'protocol':'odisseu-root-code-v2','files':{n:sha(b) for n,b in normal.items()}});ni=canonical({'protocol':'odisseu-independent-recovery-code-v1','files':{n:sha(b) for n,b in indep.items()}})
    return tree,normal,nm,indep,ni,get_source(api,source,PATH+'admitted_host_v2.py'),get_source(api,source,WORKFLOW)

def observe_incident(source):
    oldraw,old,om,h,hc,a,vs,root,bp,bpin=current();require(quiet(h) and a['depth']<7,'incident-archive-bound')
    im=read(IC/'manifest.json',0o444);verify_bundle(IC,sha(im));e=decode(read(IB/'enrollment.json'));it=decode(read(IP/'transport-profile.json',0o444));require(e['profileSha256']==it['profileSha256']==sha(oldraw) and e['codeManifestSha256']==it['codeManifestSha256']==sha(im) and e['normalCodeManifestSha256']==sha(om) and e['parentRootReceiptSha256']==a['rootReceiptSha256'],'incident-old-independent-binding')
    j=Journal(BASE/'journal');ij=open_epoch(IB,sha(oldraw),a['rootReceiptSha256'],sha(im),previous=it.get('previousProfileSha256'),activation=a['activationCompleteSha256'] if it.get('previousProfileSha256') else None)
    with j.lock(),ij.lock():
        l=verify_chain(BASE,j,sha(oldraw),a,bp,bpin);require(not l['edges'] and {f.name for f in j.path.iterdir()}=={'lock'} and {f.name for f in ij.path.iterdir()}=={'lock','epoch-anchor.json'},'incident-current-empty-epoch-only')
        cp=parent_checkpoint(a,l,vs,root);body,nh,ncfg,anchor,physical,live=observe(BASE,hc,oldraw,h,a,stable,cp);eraw=sign(body,EV_DOMAIN,root.sign,verifier(root));ot={n:read(BASE/'templates'/n) for n in TEMPLATES};require({n:sha(v) for n,v in ot.items()}==nh.cfg['template']['hashes'],'incident-reviewed-old-templates')
        tree,rp,nt,collector,guard=reviewed_guard(nh,source,ot);t,normal,nm,indep,ni,ev,wf=source_bundle(nh,source,om,im);require(t==tree,'incident-reviewed-source-tree');b,policy=verify_enrollment(l['effectiveBaseline'],bp,bpin);require({k:sha(slot_reader(nh,live)(k,policy)) for k in policy.slots}==b['baselineFileHashes'],'incident-baseline-slot-proof')
        p={'oldProfileSha256':sha(oldraw),'parentRootReceiptSha256':a['rootReceiptSha256'],'parentActivationCompleteSha256':a['activationCompleteSha256'],'normalLineageSha256':l['normalLineageSha256'],'normalPriorReleaseReceiptSha256':l['normalPriorReleaseReceiptSha256'],'incidentEvidenceSha256':sha(eraw),'oldPriorIdentity':a['current'],'repairedPriorIdentity':body['newPriorIdentity'],'oldHostCodeManifestSha256':sha(canonical(rp['oldCode'])),'newHostCodeManifestSha256':sha(canonical(rp['newCode'])),'oldNormalCodeManifestSha256':sha(om),'newNormalCodeManifestSha256':sha(nm),'oldIndependentCodeManifestSha256':sha(im),'newIndependentCodeManifestSha256':sha(ni),'oldBaselineSha256':sha(l['effectiveBaseline']),'oldBuilderTreeSha':old['builderTreeSha'],'newBuilderTreeSha':tree,'reviewedSourceSha':source,'oldTemplateSha256':sha(canonical(rp['oldTemplates'])),'guardedTemplateSha256':sha(canonical(rp['newTemplates'])),'unchangedKeysSha256':keys_digest(old,root,bpin),'operation':'install-reviewed-topology-guard','releaseAuthority':False};request(p,body,sha(eraw))
    return p,eraw,nh,j,ij,oldraw,old,om,im,root,vs,bp,bpin,l,physical,rp,ot,nt,collector,guard,normal,nm,indep,ni,ev,wf

def review(source):
    require(os.geteuid()==0 and matches(HEX40,source),'incident-review-root');p,eraw,nh,j,ij,oldraw,old,om,im,root,vs,bp,bpin,l,physical,rp,ot,nt,collector,guard,normal,nm,indep,ni,ev,wf=observe_incident(source)
    q=sha(canonical(p));d=folder(q);require(not any(os.path.lexists(x) for x in (d,codefolder(q),icodefolder(q))),'incident-review-existing');d.mkdir(mode=0o700);sync(BASE);write_code(codefolder(q),normal,nm);write_code(icodefolder(q),indep,ni)
    for n,b in (('review.json',canonical(p)),('incident-evidence.json',eraw),('physical-evidence.json',canonical({'physicalEvidenceSha256':physical,'releaseAuthority':False})),('new-evidence.py',ev),('workflow.sha256',sha(wf).encode())):exclusive(d/n,b)
    return {'reviewRequest':canonical(p).decode(),'reviewRequestSha256':q,'incidentEvidenceEnvelope':eraw.decode(),'releaseAuthority':False}

def maintain(q,raw):
    d=folder(q);req=decode(read(d/'review.json'));require(sha(canonical(req))==q,'incident-review-pin')
    p,eraw,h,j,ij,oldraw,old,om,im,root,vs,bp,bpin,l,physical,rp,ot,nt,collector,guard,normal,nm,indep,ni,ev,wf=observe_incident(req['reviewedSourceSha']);body=validate_incident(__import__('prior_restore_reconciliation_v2').signed(eraw,EV_DOMAIN,verifier(root)))
    require(req==p and eraw==read(d/'incident-evidence.json') and physical==decode(read(d/'physical-evidence.json'))['physicalEvidenceSha256'] and read(d/'new-evidence.py')==ev and read(d/'workflow.sha256')==sha(wf).encode() and manifest(nm,codefolder(q),0) and verify_bundle(icodefolder(q),sha(ni)),'incident-review-drift')
    owner=approval(raw,vs,clock(),body,sha(eraw));require({k:owner[k] for k in REQUEST}==req,'incident-owner-review');t=stagefolder(owner['ticket']);require(not os.path.lexists(t),'incident-stage-existing')
    with ij.lock():
        require({f.name for f in ij.path.iterdir()}=={'lock','epoch-anchor.json'} and quiet(h),'incident-independent-busy')
        def final(p,receipts,cfg,cur,cp):
            # No profile activation here: write exact inert staged new profile
            # and signed baseline while the guarded prior is actually READY.
            obsolete={'bootstrapEvidenceSha256','coldEvidenceSha256','ancestorEvidenceSha256','oldBaselineSeedSha256'}
            hc=canonical(cfg);n={**{k:v for k,v in old.items() if k not in obsolete},'recoveryProtocol':'runtime-incident-v1','parentRootReceiptSha256':p['parentRootReceiptSha256'],'parentActivationCompleteSha256':p['parentActivationCompleteSha256'],'normalLineageSha256':p['normalLineageSha256'],'normalPriorReleaseReceiptSha256':p['normalPriorReleaseReceiptSha256'],'incidentEvidenceSha256':p['incidentEvidenceSha256'],'independentCodeManifestSha256':p['newIndependentCodeManifestSha256'],'hostProfileSha256':sha(hc),'evidenceSha256':sha(ev),'builderTreeSha':p['newBuilderTreeSha'],'workflowSha256':sha(wf)};nr=canonical(n)
            b,policy=verify_enrollment(l['effectiveBaseline'],bp,bpin);nb=canonical(_signed(ENROLLMENT,{**b,'profileSha256':sha(nr)},key('baseline-signing.der').sign,bp,bpin));require(verify_enrollment(nb,bp,bpin)[0]=={**b,'profileSha256':sha(nr)},'incident-new-baseline')
            # New exact collector must be the module used by new Host rather
            # than the previous imported module in this root process.
            sys.modules['physical_topology']=adapter.new_t;fresh=module_from(d/'new-evidence.py',sha(ev),'incident_new_host').Host(BASE,n,cfg);st,live=stable(fresh,{'current':cur});require({k:sha(slot_reader(fresh,live)(k,policy)) for k in policy.slots}==b['baselineFileHashes'],'incident-final-baseline-slots')
            proof=sha(canonical({'current':cur,'checkpoint':cp,'physicalEvidenceSha256':st,'newProfileSha256':sha(nr),'hostCodeManifestSha256':p['newHostCodeManifestSha256'],'maintenanceEvidenceSha256':sha(canonical(receipts)),'releaseAuthority':False}));t.mkdir(mode=0o700);sync(BASE)
            for k,v in (('owner-approval.json',raw),('incident-evidence.json',eraw),('new-profile.json',nr),('new-host-profile.json',hc),('new-evidence.py',ev),('new-baseline.json',nb),('old-manifest.json',om),('new-manifest.json',nm)):exclusive(t/k,v)
            return {'current':cur,'checkpoint':cp,'newProfileSha256':sha(nr),'newBaselineSha256':sha(nb),'newEvidenceSha256':proof,'physicalEvidenceSha256':st,'ready':True,'writerOpen':True,'sourceRetired':True,'releaseAuthority':False}
        adapter=FixedRuntime(h,j,raw,vs,body,sha(eraw),rp,ot,nt,collector,guard,lambda:quiet(h),final)
        result=execute(j,adapter.adapter(),raw,vs,body,sha(eraw),clock,root.sign,verifier(root));exclusive(t/'root-receipt.json',result);sync(t)
    return envelope('release/runtime-incident-v1-stage',{'kind':'root-runtime-incident-stage-v1','receiptEnvelope':result.decode(),'newBaselineEnvelope':read(t/'new-baseline.json').decode(),'incidentEvidenceEnvelope':eraw.decode()},root,clock())

def activation(ticket,raw):
    t=stagefolder(ticket);s=stage_files(t,0);oldraw=read(BASE/'profile.json');old=decode(oldraw);root=key('root-signing.der');vs=pinned_ed25519_verifier(old['siteSPKI'],old['siteKeySha256']);bp,bpin=pub(key('baseline-signing.der'));eraw=read(t/'incident-evidence.json');from prior_restore_reconciliation_v2 import signed
    e=validate_incident(signed(eraw,EV_DOMAIN,verifier(root)));r=root_receipt(s['root-receipt.json'],verifier(root),s['owner-approval.json'],vs,e,sha(eraw));require(r['ticket']==ticket and r['oldProfileSha256']==sha(oldraw),'incident-activation-profile');p=approval(s['owner-approval.json'],vs,r['claimedAt'],e,sha(eraw));q=sha(canonical({k:p[k] for k in REQUEST}));d=folder(q)
    require(read(d/'review.json')==canonical({k:p[k] for k in REQUEST}) and read(d/'incident-evidence.json')==eraw and read(d/'new-evidence.py')==s['new-evidence.py'],'incident-activation-review-files')
    newp=decode(s['new-profile.json']);newhc=decode(s['new-host-profile.json']);h=module_from(t/'new-evidence.py',sha(s['new-evidence.py']),'guarded_actual_host').Host(BASE,newp,newhc)
    require(newp['hostProfileSha256']==sha(s['new-host-profile.json']) and newp['evidenceSha256']==sha(s['new-evidence.py']) and newhc['initial']==r['current'] and sha(canonical(newhc['hostCode']))==r['newHostCodeManifestSha256'] and sha(canonical(newhc['template']['hashes']))==r['guardedTemplateSha256'],'incident-activation-new-host')
    j=Journal(BASE/'journal');im=read(IC/'manifest.json',0o444);it=decode(read(IP/'transport-profile.json',0o444));ij=open_epoch(IB,r['oldProfileSha256'],r['parentRootReceiptSha256'],sha(im),previous=it.get('previousProfileSha256'),activation=r['parentActivationCompleteSha256'] if it.get('previousProfileSha256') else None)
    def verified_staged(_r,_s):
        tree,normal,nm,indep,ni,ev,wf=source_bundle(h,r['reviewedSourceSha'],s['old-manifest.json'],im);require(tree==r['newBuilderTreeSha'] and nm==s['new-manifest.json'] and sha(ni)==r['newIndependentCodeManifestSha256'] and ev==s['new-evidence.py'] and sha(wf)==newp['workflowSha256'],'incident-activation-source-pins')
        st,live=stable(h,{'current':r['current']});b,policy=verify_enrollment(read(BASE/'public-baseline.json'),bp,bpin);nb,_=verify_enrollment(s['new-baseline.json'],bp,bpin);require(nb=={**b,'profileSha256':r['newProfileSha256']} and {k:sha(slot_reader(h,live)(k,policy)) for k in policy.slots}==b['baselineFileHashes'],'incident-activation-baseline')
        prefix='runtime-incident-'+ticket;from runtime_incident_execution_v1 import PHASES
        from runtime_incident_execution_v1 import phase_receipt
        rows=[];prev=None
        for phase in PHASES:
            rec=j._checked(prefix+'-'+phase+'-complete.json');phase_receipt(phase,rec,r['repairedPriorIdentity'],prev,e);rows.append(rec);prev=rec
        require(sha(canonical(rows))==r['maintenanceEvidenceSha256'] and prev['current']==r['current'] and prev['checkpoint']==r['checkpoint'],'incident-activation-phase-chain')
        evproof=sha(canonical({'current':r['current'],'checkpoint':r['checkpoint'],'physicalEvidenceSha256':st,'newProfileSha256':r['newProfileSha256'],'hostCodeManifestSha256':r['newHostCodeManifestSha256'],'maintenanceEvidenceSha256':r['maintenanceEvidenceSha256'],'releaseAuthority':False}))
        return evproof==r['newEvidenceSha256']
    def verify_new(s,r,archive):
        nxt=module_from(BASE/'admitted_host_v2.py',newp['evidenceSha256'],'incident_activated_host').Host(BASE,newp,newhc);return stable(nxt,{'current':r['current']})[0]
    result=activate(t,j,ij,base=BASE,code=CODE,config=CONFIG,new_code=codefolder(q),inbox=IN,outbox=OUT,transport_uid=pwd.getpwnam('odisseu-release-v2-transport').pw_uid,ibase=IB,icode=IC,iconfig=IP,new_icode=icodefolder(q),ii=II,io=IO,independent_uid=pwd.getpwnam('odisseu-recovery-v1-transport').pw_uid,ack_raw=raw,verify_site=vs,verify_root=verifier(root),sign_root=root.sign,verify_current=lambda:stable(h,{'current':r['current']})[0],verify_staged=verified_staged,verify_new=verify_new,quiet=lambda:quiet(h),key_digest=lambda:keys_digest(old,root,bpin),clock=clock)
    return envelope('release/runtime-incident-v1-complete',{'kind':'root-runtime-incident-complete-v1','completionEnvelope':result.decode()},root,clock())

def emit(ticket,phase):
    t=stagefolder(ticket);root=key('root-signing.der');vr=verifier(root);from prior_restore_reconciliation_v2 import signed
    if phase=='stage':
        r=read(t/'root-receipt.json');b=signed(r,ROOT,vr);require(b['ticket']==ticket and sha(read(t/'new-baseline.json'))==b['newBaselineSha256'] and sha(read(t/'incident-evidence.json'))==b['incidentEvidenceSha256'],'incident-stage-relay-pin');return envelope('release/runtime-incident-v1-stage',{'kind':'root-runtime-incident-stage-v1','receiptEnvelope':r.decode(),'newBaselineEnvelope':read(t/'new-baseline.json').decode(),'incidentEvidenceEnvelope':read(t/'incident-evidence.json').decode()},root,clock())
    require(phase=='complete','incident-relay-phase');raw=read(t/'activation.complete');from runtime_incident_transition_v1 import COMPLETE
    c=signed(raw,COMPLETE,vr);require(c['ticket']==ticket and c['releaseAuthority'] is False,'incident-complete-relay-pin');return envelope('release/runtime-incident-v1-complete',{'kind':'root-runtime-incident-complete-v1','completionEnvelope':raw.decode()},root,clock())

def resume_timers(ticket,raw):
    t=stagefolder(ticket);s=stage_files(t,0);oldraw,old,om,h,hc,a,vs,root,bp,bpin=current();e=decode(read(IB/'enrollment.json'));it=decode(read(IP/'transport-profile.json',0o444));eraw=read(t/'incident-evidence.json');from prior_restore_reconciliation_v2 import signed
    ev=validate_incident(signed(eraw,EV_DOMAIN,verifier(root)));c=read(t/'activation.complete');ackraw=read(t/'site-activation-ack.json');p=resume(raw,pinned_ed25519_verifier(e['siteSPKI'],e['sitePin']),c,verifier(root),ackraw,vs,s['root-receipt.json'],s['owner-approval.json'],ev,sha(eraw),clock())
    require(p['ticket']==ticket and p['newProfileSha256']==sha(oldraw)==a['profileSha256']==e['profileSha256']==it['profileSha256'] and p['rootReceiptSha256']==a['rootReceiptSha256']==e['parentRootReceiptSha256'] and p['activationCompleteSha256']==a['activationCompleteSha256'] and sha(om)==p['newNormalCodeManifestSha256']==e['normalCodeManifestSha256'] and p['newIndependentCodeManifestSha256']==e['codeManifestSha256']==it['codeManifestSha256'] and keys_digest(old,root,bpin)==p['unchangedKeysSha256'],'incident-resume-epoch')
    verify_bundle(IC,p['newIndependentCodeManifestSha256']);open_epoch(IB,sha(oldraw),a['rootReceiptSha256'],e['codeManifestSha256'],previous=p['oldProfileSha256'],activation=a['activationCompleteSha256']);quiet(h);stable(h,a)
    # Verify exact unit paths, users, targets and absence of injected commands
    # before enabling any timer. No bot/controller or DB service is started.
    from systemd_executor_guard_v1 import static_unit
    for n in (*TIMERS,*SERVICES,*UNIT_NAMES):
        row=static_unit(n,UNITS/n,runner=h.call);require(row['DropInPaths']=='' and row['FragmentPath']==str(UNITS/n) and row['ActiveState'] in ('inactive','failed'),'incident-resume-unit')
        if n.endswith('.timer'):require(row['Unit']==n.removesuffix('.timer')+'.service' and row['ActiveState']=='inactive','incident-resume-timer')
        else:
            role='root' if '-root.service' in n else 'transport';independent=n.startswith('odisseu-independent-');exe='/opt/odisseu-independent-recovery-code-v1/independent_recovery_entry_v1.py' if independent else '/opt/odisseu-contabo-release-code-v2/entry_v2.py';user='root' if role=='root' else 'odisseu-recovery-v1-transport' if independent else 'odisseu-release-v2-transport'
            require(row['ExecStartPre']==row['ExecStartPost']=='' and row['MainPID']=='0' and row['ExecStart'].count('argv[]=')==1 and re.search(r'argv\[\]=/usr/bin/python3 -I -B '+re.escape(exe)+' '+role+r' ;',row['ExecStart']) and (row['User']==user or role=='root' and not independent and row['User']==''),'incident-resume-execstart')
    require(not any(os.path.lexists(t/n) for n in ('resume.intent','resume.complete')),'incident-resume-attempt');exclusive(t/'resume.intent',canonical({'permissionSha256':sha(raw),'claimedAt':clock(),'releaseAuthority':False}));sync(t);require(clock()<p['expiresAt'],'incident-resume-expired');timers=(*TIMERS,*[x for x in UNIT_NAMES if x.endswith('.timer')]);subprocess.run(['/usr/bin/systemctl','start',*timers],check=True,timeout=30,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);require(all(h.call(['/usr/bin/systemctl','is-active',n]).strip()==b'active' for n in timers),'incident-resume-timers');stable(h,a);exclusive(t/'resume.complete',canonical({'permissionSha256':sha(raw),'timers':list(timers),'releaseAuthority':False}));sync(t);return True
