"""Fixed one-shot review and frozen preparation entry (no invocation on import).
No CLI/generic shell. Future normal root transport registration and Site
owner routing must be reviewed independently before operational availability.
"""
import os,pathlib,time,sys
from plan_contract import canonical,decode,require,sha,matches,HEX40,HEX64,TICKET,pinned_ed25519_verifier
from candidate_builder import exclusive,sync
from prior_restore_activation_v2 import exact,manifest
from phase_journal import Journal
from repeated_recovery_entry_v3 import read,key,pub,verifier,get_source,tree_at
from recovery_bootstrap_entry_v4 import current,write_code
from runtime_incident_entry_v1 import quiet,keys_digest
from recovery_bootstrap_installer_v4 import BASE as IB,CODE as IC,CONFIG as IP,verify_bundle
from entry_v2 import BASE,CODE
from github_node_pack_v2 import ENROLLMENT,verify_enrollment
from github_node_provenance_v2 import WORKFLOW,BUILDER_PATH
from baseline_rotation_v2 import _signed
from independent_epoch_journal_v1 import open_epoch
from independent_recovery_restore_v1 import replace_two
from coherent_frozen_host_upgrade_v2 import reviewed_source
from coherent_frozen_repair_v1 import plan,approval,observe_context,EVIDENCE,REQUEST
from coherent_frozen_repair_runtime_v1 import FixedRepairRuntime,render_preflight
from coherent_frozen_entry_v2 import staged_context as predecessor_context
from coherent_frozen_repair_transition_v1 import PREPARED,sign,prepared
PATH='/'.join(BUILDER_PATH)+'/'
ADD={'coherent_frozen_host_upgrade_v2.py','coherent_frozen_runtime_v2.py','coherent_frozen_transition_v2.py','coherent_frozen_entry_v2.py','coherent_frozen_activation_v2.py','coherent_frozen_resume_guard_v2.py','coherent_frozen_phase_v2.py'}|{'coherent_frozen_repair_v1.py','coherent_frozen_repair_transition_v1.py','coherent_frozen_repair_runtime_v1.py','coherent_frozen_repair_entry_v1.py','coherent_frozen_repair_activation_v1.py','coherent_frozen_repair_phase_v1.py','coherent_frozen_repair_resume_guard_v1.py'}
CHANGE={'admitted_host_v2.py','topology_guard_wiring.py','guarded_runtime_adapter_v1.py','repeated_recovery_archive_v3.py','entry_v2.py','machine_v2.py','prior_restore_relay_v2.py'}

def clock():return int(time.time())
def folder(q):require(matches(HEX64,q),'coherent-review-digest');return BASE/('coherent-frozen-repair-review-'+q)
def normal_folder(q):return CODE.with_name(CODE.name+'-coherent-repair-'+q)
def independent_folder(q):return IC.with_name(IC.name+'-coherent-repair-'+q)
def stagefolder(t):require(matches(TICKET,t),'coherent-frozen-ticket');return BASE/('prior-recovery-stage-'+t)
def source_bundle(h,source,om,im):
    api=h.github();tree=tree_at(api,source);oldn=decode(om)['files'];oldi=decode(im)['files']
    require(CHANGE<=set(oldn) and set(oldn)<=set(oldi) and not ADD&(set(oldn)|set(oldi)),'coherent-source-scope')
    normal={};independent={}
    for n in set(oldi)|ADD:
        b=get_source(api,source,'deploy/contabo-datomic-pro/runtime/'+n if n=='topology_guard_wiring.py' else PATH+n)
        if n in oldn and n not in CHANGE:require(sha(b)==oldn[n],'coherent-source-normal-drift')
        if n in oldi and n not in CHANGE|{'independent_recovery_entry_v1.py'}:require(sha(b)==oldi[n],'coherent-source-independent-drift')
        if n in set(oldn)|ADD:normal[n]=b
        independent[n]=b
    nm=canonical({'protocol':'odisseu-root-code-v2','files':{n:sha(b) for n,b in normal.items()}})
    ni=canonical({'protocol':'odisseu-independent-recovery-code-v1','files':{n:sha(b) for n,b in independent.items()}})
    return tree,normal,nm,independent,ni,normal['admitted_host_v2.py'],get_source(api,source,WORKFLOW)
def context(ticket):
    ctx=predecessor_context(ticket);t,o,er,rv,rr,r,np,h,parent,vs,root,bp,bpin,j,ij=ctx
    raw=read(BASE/'profile.json');p=decode(raw);m=read(CODE/'manifest.json',0o444);im=read(IC/'manifest.json',0o444)
    require(parent['depth']<7 and sha(raw)==r['profileSha256'] and sha(m)==r['oldNormalCodeManifestSha256'] and sha(im)==r['independentCodeManifestSha256'],'coherent-repair-current-pins')
    return raw,p,m,h,read(t/'new-host-profile.json'),parent,vs,root,bp,bpin,im,j,ij,ctx
def review(source,superseded_ticket):
    require(os.geteuid()==0 and matches(HEX40,source) and matches(TICKET,superseded_ticket),'coherent-frozen-review-root')
    raw,p,m,h,hc,parent,vs,root,bp,bpin,im,j,ij,ctx=context(superseded_ticket)
    with j.lock(),ij.lock():
        require({f.name for f in ij.path.iterdir()}=={'lock','epoch-anchor.json'},'coherent-frozen-independent-busy')
        e,x=observe_context(ctx,clock);eraw=sign(e,EVIDENCE,root.sign,verifier(root))
        tree,n,nm,i,ni,ev,wf=source_bundle(h,source,m,im);reviewed=reviewed_source(h.github(),source,tree)
        ot={k:read(BASE/'templates'/k) for k in ('controller.py','prove-release.py','start-frozen.py')}
        require({k:sha(v) for k,v in ot.items()}==h.cfg['template']['hashes'],'coherent-frozen-template-pin')
        r,nt=plan(h.cfg['hostCode'],ot,reviewed);require(render_preflight(nt,h,x,e['checkpointFloor']),'coherent-repair-review-render');braw=read(BASE/'public-baseline.json');b,_=verify_enrollment(braw,bp,bpin)
        require(b['profileSha256']==sha(raw),'coherent-frozen-baseline')
        req={k:e[k] for k in REQUEST if k in e and k not in ('protocol','releaseAuthority')}
        req.update(frozenEvidenceSha256=sha(eraw),oldHostCodeManifestSha256=sha(canonical(r['oldCode'])),newHostCodeManifestSha256=sha(canonical(r['newCode'])),oldTemplateSha256=sha(canonical(r['oldTemplates'])),newTemplateSha256=sha(canonical(r['newTemplates'])),oldNormalCodeManifestSha256=sha(m),newNormalCodeManifestSha256=sha(nm),newIndependentCodeManifestSha256=sha(ni),oldBaselineSha256=sha(braw),oldBuilderTreeSha=p['builderTreeSha'],unchangedKeysSha256=keys_digest(p,root,bpin),reviewedSourceSha=source,reviewedBuilderTreeSha=tree,releaseAuthority=False)
        require(set(req)==REQUEST-{'protocol','action','ticket','approvedAt','expiresAt'},'coherent-frozen-request-shape')
        q=sha(canonical(req));d=folder(q);require(not any(os.path.lexists(y) for y in (d,normal_folder(q),independent_folder(q))),'coherent-frozen-review-exists')
        d.mkdir(mode=0o700);sync(BASE);write_code(normal_folder(q),n,nm);write_code(independent_folder(q),i,ni)
        for k,v in (('request.json',canonical(req)),('evidence.json',eraw),('host-review.json',canonical(r)),('new-evidence.py',ev),('workflow.sha256',sha(wf).encode())):exclusive(d/k,v)
        sync(d)
        return {'reviewRequest':canonical(req).decode(),'reviewRequestSha256':q,'frozenEvidenceEnvelope':eraw.decode(),'releaseAuthority':False}
def prepare(q,owner_raw):
    require(os.geteuid()==0,'coherent-frozen-prepare-root')
    d=folder(q);req=decode(read(d/'request.json'));require(sha(canonical(req))==q,'coherent-frozen-review-hash')
    raw,p,m,h,hc,parent,vs,root,bp,bpin,im,j,ij,ctx=context(req['supersededTicket']);eraw=read(d/'evidence.json');r=decode(read(d/'host-review.json'))
    with j.lock(),ij.lock():
        o,e=approval(owner_raw,vs,eraw,verifier(root),clock(),r);require({k:o[k] for k in req}==req,'coherent-frozen-owner-review')
        observed,x=observe_context(ctx,clock);require(all(observed[k]==e[k] for k in e if k!='observedAt'),'coherent-frozen-evidence-drift')
        tree,n,nm,i,ni,ev,wf=source_bundle(h,o['reviewedSourceSha'],m,im);reviewed=reviewed_source(h.github(),o['reviewedSourceSha'],tree)
        require(tree==o['reviewedBuilderTreeSha'] and sha(nm)==o['newNormalCodeManifestSha256'] and sha(ni)==o['newIndependentCodeManifestSha256'] and manifest(nm,normal_folder(q),0) and verify_bundle(independent_folder(q),sha(ni)) and ev==read(d/'new-evidence.py') and sha(wf).encode()==read(d/'workflow.sha256') and keys_digest(p,root,bpin)==o['unchangedKeysSha256'],'coherent-frozen-source-pins')
        ot={k:read(BASE/'templates'/k) for k in ('controller.py','prove-release.py','start-frozen.py')};review,nt=plan(h.cfg['hostCode'],ot,reviewed);require(review==r,'coherent-frozen-host-review')
        t=stagefolder(o['ticket']);require(not os.path.lexists(t),'coherent-frozen-stage-exists')
        adapter=FixedRepairRuntime(ctx,owner_raw,eraw,r,ot,nt,reviewed,clock)
        rec=adapter.install_and_readmit();cur=adapter.current
        # Old telemetry still bound to the original signed prior, since the
        # late recovery did not reach READY. Predict exact repin bytes inertly.
        s=pathlib.Path('/opt/odisseu-site-telemetry-v1');exporter=exact(s/'exporter.py',0,0o600,1024*1024);require(sha(exporter)==adapter.old_exporter,'coherent-frozen-old-exporter')
        oldid={**{k:parent['current'][k] for k in ('enrollmentSha256','claimSha256','topologySha256')},'node':adapter.top['roles']['node']['id'],'nodeImage':adapter.top['roles']['node']['image_id']};newid={**oldid,**{k:cur[k] for k in ('enrollmentSha256','claimSha256')}}
        new_exporter=replace_two(exporter,oldid,newid)
        cfg={**h.cfg,'hostCode':r['newCode'],'initial':cur,'initialStage':adapter.dest.name,'initialStatus':'NODE_SUCCESSOR_READMITTED_NO_RELEASE','initialExporterSha256':sha(new_exporter),'template':{**h.cfg['template'],'hashes':r['newTemplates']}}
        nh=canonical(cfg);obsolete={'bootstrapEvidenceSha256','coldEvidenceSha256','ancestorEvidenceSha256','oldBaselineSeedSha256','incidentEvidenceSha256','runtimeFenceEvidenceSha256','normalLineageSha256','normalPriorReleaseReceiptSha256'}
        newp={**{k:v for k,v in p.items() if k not in obsolete},'recoveryProtocol':'coherent-frozen-repair-v1','parentRootReceiptSha256':parent['rootReceiptSha256'],'parentActivationCompleteSha256':parent['activationCompleteSha256'],'frozenEvidenceSha256':sha(eraw),'independentCodeManifestSha256':sha(ni),'hostProfileSha256':sha(nh),'evidenceSha256':sha(ev),'builderTreeSha':tree,'workflowSha256':sha(wf)}
        nr=canonical(newp);braw=read(BASE/'public-baseline.json');require(sha(braw)==o['oldBaselineSha256'],'coherent-frozen-baseline-drift');b,_=verify_enrollment(braw,bp,bpin);nb=canonical(_signed(ENROLLMENT,{**b,'profileSha256':sha(nr)},key('baseline-signing.der').sign,bp,bpin));require(verify_enrollment(nb,bp,bpin)[0]=={**b,'profileSha256':sha(nr)},'coherent-frozen-new-baseline')
        claim=j._checked('coherent-frozen-repair-'+o['ticket']+'-intent.json')
        physical_files=('intent.json','complete.json','native-checkpoint.intent','native-checkpoint.json','old-stage-revocation.intent','recovery-statement.json','old-claim.json','new-claim.json','old-topology.json','rotate.intent','readmitted.json')
        maintenance={'readmission':rec,'files':{n:sha(read(adapter.a/n,0o400,1024*1024)) for n in physical_files},'releaseAuthority':False}
        body={**{k:o[k] for k in REQUEST-{'protocol','action','approvedAt','expiresAt'}},'protocol':PREPARED,'kind':'root-coherent-prior-readmitted-frozen-no-release','approvalSha256':sha(owner_raw),'claimedAt':claim['claimedAt'],'oldProfileSha256':sha(raw),'current':cur,'checkpoint':adapter.cp,'stage':adapter.dest.name,'startSha256':adapter.startsha,'releaseProofSha256':adapter.rr['releaseProofSha256'],'controllerSha256':adapter.rr['controllerSha256'],'sealSha256':sha(read(adapter.dest/'seal.json')),'maintenanceEvidenceSha256':sha(canonical(maintenance)),'newProfileSha256':sha(nr),'newBaselineSha256':sha(nb),'newHostProfileSha256':sha(nh),'newEvidenceCodeSha256':sha(ev),'newExporterSha256':sha(new_exporter)}
        env=sign(body,PREPARED,root.sign,verifier(root));require(prepared(env,verifier(root),owner_raw,vs,eraw,r)==body,'coherent-frozen-prepared-proof')
        t.mkdir(mode=0o700);sync(BASE)
        for k,v in (('owner-approval.json',owner_raw),('frozen-evidence.json',eraw),('prepared-receipt.json',env),('maintenance-evidence.json',canonical(maintenance)),('new-profile.json',nr),('new-host-profile.json',nh),('new-evidence.py',ev),('new-baseline.json',nb),('old-manifest.json',m),('new-manifest.json',nm),('new-independent-manifest.json',ni),('exporter-next.py',new_exporter),('review.json',canonical(r))):exclusive(t/k,v)
        sync(t);j._write('coherent-frozen-repair-'+o['ticket']+'-prepared.json',{'envelope':env.decode(),'envelopeSha256':sha(env),'releaseAuthority':False},True)
        return {'preparedReceiptEnvelope':env.decode(),'newBaselineEnvelope':nb.decode(),'releaseAuthority':False}

def staged_context(ticket):
    """After host files change, never instantiate the old pinned collector.
    Verify old signed parent/manifest independently, then exact inert new host.
    """
    from repeated_recovery_archive_v3 import parent_chain
    from admitted_host_v2 import module_from
    from coherent_frozen_repair_transition_v1 import prepared
    t=stagefolder(ticket);raw=read(BASE/'profile.json');old=decode(raw);om=read(CODE/'manifest.json',0o444);manifest(om,CODE,0)
    root=key('root-signing.der');vs=pinned_ed25519_verifier(old['siteSPKI'],old['siteKeySha256']);bp,bpin=pub(key('baseline-signing.der'))
    a=parent_chain(BASE,BASE,vs,verifier(root),full=False,installed_manifest=om,baseline_public=bp,baseline_pin=bpin)
    o=read(t/'owner-approval.json');e=read(t/'frozen-evidence.json');review=decode(read(t/'review.json'));rr=read(t/'prepared-receipt.json');r=prepared(rr,verifier(root),o,vs,e,review)
    require(r['ticket']==ticket and sha(raw)==r['profileSha256']==a['profileSha256'] and a['current']==r['previousIdentity'] and a['rootReceiptSha256']==r['parentRootReceiptSha256'] and a['activationCompleteSha256']==r['parentActivationCompleteSha256'] and sha(om)==r['oldNormalCodeManifestSha256'],'coherent-staged-old-authority')
    maint=decode(read(t/'maintenance-evidence.json'));require(sha(canonical(maint))==r['maintenanceEvidenceSha256'] and maint['releaseAuthority'] is False and maint['readmission']['current']==r['current'] and maint['readmission']['checkpoint']==r['checkpoint'],'coherent-staged-maintenance')
    arc=BASE/('coherent-frozen-repair-'+ticket)
    require(set(maint['files'])=={'intent.json','complete.json','native-checkpoint.intent','native-checkpoint.json','old-stage-revocation.intent','recovery-statement.json','old-claim.json','new-claim.json','old-topology.json','rotate.intent','readmitted.json'} and all(sha(read(arc/n,0o400,1024*1024))==d for n,d in maint['files'].items()),'coherent-staged-maintenance-files')
    newraw=read(t/'new-profile.json');np=decode(newraw);hcraw=read(t/'new-host-profile.json');hc=decode(hcraw);ev=read(t/'new-evidence.py');nb=read(t/'new-baseline.json')
    require(sha(newraw)==r['newProfileSha256'] and sha(hcraw)==r['newHostProfileSha256']==np['hostProfileSha256'] and sha(ev)==r['newEvidenceCodeSha256']==np['evidenceSha256'] and sha(nb)==r['newBaselineSha256'] and hc['initial']==r['current'] and hc['initialStage']==r['stage'] and hc['initialExporterSha256']==r['newExporterSha256'] and sha(canonical(hc['hostCode']))==r['newHostCodeManifestSha256'] and sha(canonical(hc['template']['hashes']))==r['newTemplateSha256'],'coherent-staged-new-authority')
    oldb=read(BASE/'public-baseline.json');require(sha(oldb)==r['oldBaselineSha256'] and verify_enrollment(nb,bp,bpin)[0]=={**verify_enrollment(oldb,bp,bpin)[0],'profileSha256':r['newProfileSha256']},'coherent-staged-baseline')
    # The reviewed source code runs only after the exact previous owner-bound
    # preparation receipt and new manifest hashes have independently matched.
    h=module_from(t/'new-evidence.py',sha(ev),'coherent_staged_host').Host(BASE,np,hc);require(quiet(h) and keys_digest(old,root,bpin)==r['unchangedKeysSha256'],'coherent-staged-quiet')
    im=read(IC/'manifest.json',0o444);verify_bundle(IC,sha(im));it=decode(read(IP/'transport-profile.json',0o444));require(sha(im)==r['independentCodeManifestSha256'] and it['profileSha256']==sha(raw),'coherent-staged-independent')
    j=Journal(BASE/'journal');ij=open_epoch(IB,sha(raw),a['rootReceiptSha256'],sha(im),previous=it.get('previousProfileSha256'),activation=a['activationCompleteSha256'])
    return t,o,e,review,rr,r,np,h,a,vs,root,bp,bpin,j,ij
def start_prior(ticket,start_raw):
    """Only independently signed prior-only start. No candidate or retry.
    READY if and only if exact sealed prior runtime and signed fresh witness
    can be verified, telemetry exporter repinned and old baseline slots match.
    """
    from coherent_frozen_repair_transition_v1 import start,READY,ready
    from guarded_runtime_adapter_v1 import FixedRuntime
    from recovery_bootstrap_entry_v4 import stable
    from repeated_recovery_entry_v3 import slot_reader
    t,o,e,review,rr,r,np,h,parent,vs,root,bp,bpin,j,ij=staged_context(ticket)
    with j.lock(),ij.lock():
        p=start(start_raw,vs,rr,verifier(root),o,e,review,clock());require(quiet(h) is True and {f.name for f in ij.path.iterdir()}=={'epoch-anchor.json','lock'} and sha(canonical(j._checked('active.json')))==r['failedReleaseSha256'],'coherent-start-current')
        mark=j._checked('coherent-frozen-repair-'+ticket+'-prepared.json');require(mark=={'envelope':rr.decode(),'envelopeSha256':sha(rr),'releaseAuthority':False},'coherent-start-durable-prepared')
        require(not any(os.path.lexists(t/n) for n in ('start.intent','start-approval.json','ready-receipt.json')),'coherent-start-attempt')
        x=h.context();require(x['identity']==r['current'] and x['stage'].name==r['stage'] and sha(read(x['stage']/'seal.json'))==r['sealSha256'] and x['receipt']['releaseProofSha256']==r['releaseProofSha256'] and x['receipt']['controllerSha256']==r['controllerSha256'],'coherent-start-current-stage')
        require(h.verify_frozen(x)==__import__('root_node_controls_v2').roles(x['top']) and h.verify_frozen(x)==__import__('root_node_controls_v2').roles(x['top']),'coherent-start-frozen')
        # Historical staged candidate already discarded; no stage replay.
        h.staged_top=lambda y:None
        adapter=FixedRuntime.__new__(FixedRuntime)
        adapter.h=h;adapter.j=j;adapter.a=BASE/('coherent-frozen-repair-'+ticket);adapter.prior=r['frozenIdentity'];adapter.exporter_identity=r['previousIdentity'];adapter.current=r['current'];adapter.top=x['top'];adapter.dest=x['stage'];adapter.nr=x['claim'];adapter.rr=x['receipt'];adapter.startsha=r['startSha256'];adapter.ret=x['retirement'];adapter.cp=r['checkpoint'];adapter.new_t=h.t;adapter.quiet=lambda:quiet(h)
        exporter=exact(pathlib.Path('/opt/odisseu-site-telemetry-v1/exporter.py'),0,0o600,1024*1024);oldhc=decode(read(BASE/'host-profile.json'))
        require(sha(exporter)==oldhc['initialExporterSha256'],'coherent-start-old-exporter')
        adapter.old_exporter=sha(exporter);adapter.pre_release()
        at=clock();require(start(start_raw,vs,rr,verifier(root),o,e,review,at)==p,'coherent-start-claim-window')
        exclusive(t/'start.intent',canonical({'approvalSha256':sha(start_raw),'preparedReceiptSha256':sha(rr),'claimedAt':at,'releaseAuthority':False}));exclusive(t/'start-approval.json',start_raw);sync(t)
        # Never repeat these physical calls on an unresolved intent.
        phases=[]
        for name,fn in (('frozen',adapter.frozen),('prior-ready',adapter.ready),('telemetry',adapter.telemetry)):
            exclusive(t/(name+'.intent'),canonical({'phase':name,'identity':r['current'],'releaseAuthority':False}))
            rec=fn(p,phases[-1] if phases else None,at)
            require(rec['phase']==name and rec['current']==r['current'] and rec['checkpoint']==r['checkpoint'] and rec['releaseAuthority'] is False,'coherent-start-phase-result')
            exclusive(t/(name+'.complete'),canonical(rec));sync(t);phases.append(rec)
        require(adapter.new_exporter==r['newExporterSha256'] and exact(pathlib.Path('/opt/odisseu-site-telemetry-v1/exporter.py'),0,0o600,1024*1024)==read(t/'exporter-next.py',0o400,1024*1024),'coherent-start-new-exporter')
        st,live=stable(h,{'current':r['current']});b,policy=verify_enrollment(read(BASE/'public-baseline.json'),bp,bpin)
        require({k:sha(slot_reader(h,live)(k,policy)) for k in policy.slots}==b['baselineFileHashes'],'coherent-ready-original-baseline-slots')
        require(sha(canonical(j._checked('active.json')))==r['failedReleaseSha256'],'coherent-ready-failure-preserved')
        body={**r,'protocol':READY,'kind':'root-coherent-prior-ready-no-candidate','preparedReceiptSha256':sha(rr),'startApprovalSha256':sha(start_raw),'startClaimedAt':at,'readyEvidenceSha256':sha(canonical(phases)),'physicalEvidenceSha256':st,'ready':True,'writerOpen':True,'sourceRetired':True,'telemetryReady':True}
        env=sign(body,READY,root.sign,verifier(root));require(ready(env,verifier(root),rr,o,vs,e,review,start_raw)==body,'coherent-ready-signed')
        exclusive(t/'ready-receipt.json',env);exclusive(t/'root-receipt.json',env);sync(t);j._write('coherent-frozen-repair-'+ticket+'-ready.json',{'envelope':env.decode(),'envelopeSha256':sha(env),'releaseAuthority':False},True)
        return {'readyReceiptEnvelope':env.decode(),'newBaselineEnvelope':read(t/'new-baseline.json').decode(),'releaseAuthority':False}

def activate_epoch(ticket,ack_raw):
    """Owner ACK archives the original active failure and reviewed prior
    recovery, switches only executor profiles/code, does not restart bot.
    Site must independently CAS exact baseline/tree before signed resume.
    """
    import pwd
    from entry_v2 import CONFIG,IN,OUT
    from recovery_bootstrap_installer_v4 import IN as II,OUT as IO
    from coherent_frozen_repair_activation_v1 import activate
    from coherent_frozen_repair_transition_v1 import ready
    from recovery_bootstrap_entry_v4 import stable
    from repeated_recovery_entry_v3 import slot_reader
    t,o,e,review,rr,r,np,h,parent,vs,root,bp,bpin,j,ij=staged_context(ticket)
    start_raw=read(t/'start-approval.json');ready_raw=read(t/'ready-receipt.json');result=ready(ready_raw,verifier(root),rr,o,vs,e,review,start_raw)
    phase_rows=[decode(read(t/(name+'.complete'))) for name in ('frozen','prior-ready','telemetry')]
    require(sha(canonical(phase_rows))==result['readyEvidenceSha256'] and all(x['current']==result['current'] and x['releaseAuthority'] is False for x in phase_rows),'coherent-activate-ready-evidence')
    req=decode(read(folder(sha(canonical({k:result[k] for k in REQUEST-{'protocol','action','ticket','approvedAt','expiresAt'}})))/'request.json'))
    q=sha(canonical(req));old=decode(read(BASE/'profile.json'));im=read(IC/'manifest.json',0o444)
    def current_ready():return stable(h,{'current':result['current']})[0]
    def verify_staged(r,s):
        tr,n,nm,i,ni,ev,wf=source_bundle(h,result['reviewedSourceSha'],s['old-manifest.json'],im)
        require(tr==result['reviewedBuilderTreeSha'] and nm==s['new-manifest.json'] and sha(ni)==result['newIndependentCodeManifestSha256'] and ev==s['new-evidence.py'] and sha(wf)==np['workflowSha256'],'coherent-activate-source')
        st,live=stable(h,{'current':result['current']});b,policy=verify_enrollment(read(BASE/'public-baseline.json'),bp,bpin)
        require(st==result['physicalEvidenceSha256'] and {k:sha(slot_reader(h,live)(k,policy)) for k in policy.slots}==b['baselineFileHashes'],'coherent-activate-live-slots')
        return True
    def verify_new(s,r,archive):
        from admitted_host_v2 import module_from
        nxt=module_from(BASE/'admitted_host_v2.py',np['evidenceSha256'],'coherent_activated_host').Host(BASE,np,decode(s['new-host-profile.json']))
        return stable(nxt,{'current':result['current']})[0]
    env=activate(t,j,ij,base=BASE,code=CODE,config=CONFIG,new_code=normal_folder(q),inbox=IN,outbox=OUT,transport_uid=pwd.getpwnam('odisseu-release-v2-transport').pw_uid,ibase=IB,icode=IC,iconfig=IP,new_icode=independent_folder(q),ii=II,io=IO,independent_uid=pwd.getpwnam('odisseu-recovery-v1-transport').pw_uid,ack_raw=ack_raw,verify_site=vs,verify_root=verifier(root),sign_root=root.sign,verify_current=current_ready,verify_staged=verify_staged,verify_new=verify_new,quiet=lambda:quiet(h),key_digest=lambda:keys_digest(old,root,bpin),clock=clock)
    return {'completionEnvelope':env.decode(),'releaseAuthority':False}

def resume_timers(ticket,raw):
    """Only independent Site's signed post-CAS permission may resume executors.
    Actual four service/unit configurations are independently verified. No
    Node, writer, storage or controller operation is issued.
    """
    import subprocess,re
    from coherent_frozen_repair_transition_v1 import ready,completion,resume
    from recovery_bootstrap_entry_v4 import stable
    from prior_restore_host_v2 import TIMERS,SERVICES
    from recovery_bootstrap_installer_v4 import UNIT_NAMES,UNITS
    from systemd_executor_guard_v1 import static_unit
    t=stagefolder(ticket);pr=read(t/'prepared-receipt.json');owner=read(t/'owner-approval.json');eraw=read(t/'frozen-evidence.json');review=decode(read(t/'review.json'));sraw=read(t/'start-approval.json');rr=read(t/'root-receipt.json');ack=read(t/'site-activation-ack.json');craw=read(t/'activation.complete')
    profile_raw,p,m,h,hc,a,vs,root,bp,bpin=current();r=ready(rr,verifier(root),pr,owner,vs,eraw,review,sraw);c=completion(craw,verifier(root),ack,vs,rr,r)
    e=decode(read(IB/'enrollment.json'));it=decode(read(IP/'transport-profile.json',0o444))
    permission=resume(raw,pinned_ed25519_verifier(e['siteSPKI'],e['sitePin']),craw,c,clock())
    require(permission['ticket']==ticket and sha(profile_raw)==c['newProfileSha256']==a['profileSha256']==e['profileSha256']==it['profileSha256'] and a['rootReceiptSha256']==sha(rr)==e['parentRootReceiptSha256'] and a['activationCompleteSha256']==sha(craw) and c['newNormalCodeManifestSha256']==sha(m)==e['normalCodeManifestSha256'] and c['newIndependentCodeManifestSha256']==e['codeManifestSha256']==it['codeManifestSha256'] and keys_digest(p,root,bpin)==c['unchangedKeysSha256'],'coherent-resume-pins')
    verify_bundle(IC,c['newIndependentCodeManifestSha256']);open_epoch(IB,sha(profile_raw),sha(rr),e['codeManifestSha256'],previous=c['oldProfileSha256'],activation=sha(craw));require(quiet(h) is True,'coherent-resume-quiet');stable(h,a)
    for n in (*TIMERS,*SERVICES,*UNIT_NAMES):
        row=static_unit(n,UNITS/n,runner=h.call);require(row['DropInPaths']=='' and row['FragmentPath']==str(UNITS/n) and row['ActiveState'] in ('inactive','failed'),'coherent-resume-unit')
        if n.endswith('.timer'):require(row['Unit']==n.removesuffix('.timer')+'.service' and row['ActiveState']=='inactive','coherent-resume-timer')
        else:
            role='root' if '-root.service' in n else 'transport';independent=n.startswith('odisseu-independent-');exe='/opt/odisseu-independent-recovery-code-v1/independent_recovery_entry_v1.py' if independent else '/opt/odisseu-contabo-release-code-v2/entry_v2.py';user='root' if role=='root' else 'odisseu-recovery-v1-transport' if independent else 'odisseu-release-v2-transport'
            require(row['ExecStartPre']==row['ExecStartPost']=='' and row['MainPID']=='0' and row['ExecStart'].count('argv[]=')==1 and re.search(r'argv\[\]=/usr/bin/python3 -I -B '+re.escape(exe)+' '+role+r' ;',row['ExecStart']) and (row['User']==user or role=='root' and not independent and row['User']==''),'coherent-resume-execstart')
    require(not any(os.path.lexists(t/n) for n in ('site-resume.json','resume.intent','resume.complete')),'coherent-resume-attempt')
    at=clock();require(resume(raw,pinned_ed25519_verifier(e['siteSPKI'],e['sitePin']),craw,c,at)==permission,'coherent-resume-expired')
    exclusive(t/'site-resume.json',raw);exclusive(t/'resume.intent',canonical({'permissionSha256':sha(raw),'claimedAt':at,'releaseAuthority':False}));sync(t);require(clock()<permission['expiresAt'],'coherent-resume-expired-before-start')
    timers=(*TIMERS,*[x for x in UNIT_NAMES if x.endswith('.timer')]);subprocess.run(['/usr/bin/systemctl','start',*timers],check=True,timeout=30,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    require(all(h.call(['/usr/bin/systemctl','is-active',n]).strip()==b'active' for n in timers),'coherent-resume-timers');stable(h,a)
    exclusive(t/'resume.complete',canonical({'permissionSha256':sha(raw),'timers':list(timers),'releaseAuthority':False}));sync(t);return True

def emit(ticket,phase):
    """Fresh root machine envelope only from exact durable signed phases."""
    from prior_restore_reconciliation_v2 import signed
    from machine_v2 import envelope
    from coherent_frozen_repair_transition_v1 import PREPARED,READY,COMPLETE
    t=stagefolder(ticket);root=key('root-signing.der');vr=verifier(root)
    require(phase in ('prepared','ready','complete'),'coherent-relay-phase')
    if phase=='prepared':
        raw=read(t/'prepared-receipt.json');body=signed(raw,PREPARED,vr);require(body['ticket']==ticket and sha(read(t/'new-baseline.json'))==body['newBaselineSha256'] and sha(read(t/'frozen-evidence.json'))==body['frozenEvidenceSha256'],'coherent-relay-prepared-pin')
        data={'kind':'root-coherent-frozen-repair-prepared-v1','preparedReceiptEnvelope':raw.decode(),'newBaselineEnvelope':read(t/'new-baseline.json').decode(),'frozenEvidenceEnvelope':read(t/'frozen-evidence.json').decode()}
    elif phase=='ready':
        raw=read(t/'root-receipt.json');body=signed(raw,READY,vr);require(body['ticket']==ticket and sha(read(t/'prepared-receipt.json'))==body['preparedReceiptSha256'] and sha(read(t/'start-approval.json'))==body['startApprovalSha256'],'coherent-relay-ready-pin')
        data={'kind':'root-coherent-frozen-repair-ready-v1','readyReceiptEnvelope':raw.decode()}
    else:
        raw=read(t/'activation.complete');body=signed(raw,COMPLETE,vr);require(body['ticket']==ticket and body['releaseAuthority'] is False,'coherent-relay-complete-pin')
        data={'kind':'root-coherent-frozen-repair-complete-v1','completionEnvelope':raw.decode()}
    return envelope('release/coherent-frozen-repair-v1-'+phase,data,root,clock())
