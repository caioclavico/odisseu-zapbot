"""Fixed initial code-only transition from healthy signed incident epoch.
No runtime, holder, data, claim, boot or key changes. Allowlist the exact
reviewed code change; owner approves only this immutable derived request.
This initial tool is owner-run because faulty installed roots cannot poll."""
import os,pathlib,pwd,sys,time,subprocess,re
from plan_contract import canonical,decode,require,sha,matches,HEX40,HEX64,TICKET,pinned_ed25519_verifier
from candidate_builder import exclusive,sync
from prior_restore_activation_v2 import exact,manifest,stage_files
from phase_journal import Journal
from repeated_recovery_entry_v3 import read,key,pub,verifier,get_source,tree_at,slot_reader
from repeated_recovery_archive_v3 import parent_chain
from recovery_bootstrap_entry_v4 import current,stable,write_code
from runtime_incident_entry_v1 import quiet,keys_digest
from prior_restore_host_v2 import TIMERS,SERVICES,module_from
from recovery_bootstrap_installer_v4 import BASE as IB,CODE as IC,CONFIG as IP,IN as II,OUT as IO,UNIT_NAMES,UNITS,verify_bundle
from entry_v2 import BASE,CODE,CONFIG,IN,OUT
from normal_release_lineage_v4 import verify_chain
from independent_epoch_journal_v1 import open_epoch
from github_node_pack_v2 import ENROLLMENT,verify_enrollment
from github_node_provenance_v2 import WORKFLOW,BUILDER_PATH
from baseline_rotation_v2 import _signed
from executor_code_transition_v1 import PROTOCOL,ROOT,REQUEST,approval,request,sign,result,root_receipt,resume,evidence_digest
from executor_code_activation_v1 import activate
from machine_v2 import envelope
PATH='/'.join(BUILDER_PATH)+'/'
NORMAL_CHANGE={'entry_v2.py','root_service_v2.py','machine_v2.py','transport_v2.py','repeated_recovery_archive_v3.py','prior_restore_relay_v2.py','normal_prior_restore_v4.py','repeated_recovery_v3.py','healthy_checkpoint_activation_v5.py','runtime_incident_activation_v1.py'}
INDEPENDENT_CHANGE={'independent_recovery_entry_v1.py','independent_recovery_restore_v1.py'}
ADD={'executor_code_transition_v1.py','executor_code_activation_v1.py','executor_code_resume_guard_v1.py','executor_code_entry_v1.py','executor_code_phase_v1.py'}

def clock():return int(time.time())
def folder(q):require(matches(HEX64,q),'executor-code-review-digest');return BASE/('executor-code-review-'+q)
def codefolder(q):return CODE.with_name(CODE.name+'-executor-code-'+q)
def icodefolder(q):return IC.with_name(IC.name+'-executor-code-'+q)
def stagefolder(t):require(matches(TICKET,t),'executor-code-ticket');return BASE/('prior-recovery-stage-'+t)

# The repair epoch already includes every code-transition module. Do not
# re-add/overwrite arbitrary files: the exact preceding six pins are the
# only admissible update scope, with every other installed byte unchanged.
POST_COHERENT_OLD={
    "claim_promotion_v2.py":"ddb57d725a221862194f23979eba158a338aeaa484e59ab90b280e1b8c269756",
    "root_node_controls_v2.py":"2d05ac49700cf194fc846c1b7b6bcc9f6f96765829d2052050767a3c4df6d087",
    "root_service_v2.py":"7a33d4bfaab3c607daaff825da90af84a5faa80ab48d14f69e5ec5a446197e39",
    "executor_code_entry_v1.py":"daad0e19cb8b641a1040e5d6a2c6dc4fad538b2d08ad8fb1274024a05e399847",
    "repeated_recovery_archive_v3.py":"2cfd9f1c7f72edde93fb00b6a52fcba68cb3b490dfd3891fadde7159647ebf65",
    "coherent_frozen_repair_v1.py":"8dfeef8fcc826b471a76ec5412e6326e3124280c8145dabdb9149e7a214a2abe",
}
POST_COHERENT_NEW={
    "claim_promotion_v2.py":"a1c1de39f341ef2570567d6c9e72d72e40d987ca6db329f2c0987335cc356ff0",
    "root_node_controls_v2.py":"0a47e535f2b3a54ded555fcb0452d8bd81d9288e943d11aa2cdd0fb295030ba0",
    "root_service_v2.py":"36058377418c9d96d8ee88242e65c87961b792d8529352ef628b9f1ff8e376a7",
    "repeated_recovery_archive_v3.py":"b28c2e3ddf4abd6f8d2abc6fbf292f52a315e0eb78f4d0fc4b20e61e22fba308",
    "coherent_frozen_repair_v1.py":"f57bcae6571c6ff04bc4567df9d3cbc98163841e57aed5038d6faabd689ebffc",
}
def post_coherent_bundle(h,source,om,im):
    api=h.github();tree=tree_at(api,source);oldn=decode(om)["files"];oldi=decode(im)["files"]
    require(set(oldn)<=set(oldi) and all(oldn[n]==oldi[n] for n in oldn) and "coherent_frozen_repair_entry_v1.py" in oldn and all(oldn.get(n)==v for n,v in POST_COHERENT_OLD.items()),"executor-code-post-coherent-old-scope")
    ni={}
    for n,old in oldi.items():
        b=get_source(api,source,"deploy/contabo-datomic-pro/runtime/"+n if n=="topology_guard_wiring.py" else PATH+n)
        require((sha(b)!=old) if n in POST_COHERENT_OLD else (sha(b)==old),"executor-code-post-coherent-change-scope")
        require(n not in POST_COHERENT_NEW or sha(b)==POST_COHERENT_NEW[n],"executor-code-post-coherent-reviewed-fix-pin")
        ni[n]=b
    nn={n:ni[n] for n in oldn}
    nm=canonical({"protocol":"odisseu-root-code-v2","files":{n:sha(b) for n,b in nn.items()}})
    imn=canonical({"protocol":"odisseu-independent-recovery-code-v1","files":{n:sha(b) for n,b in ni.items()}})
    return tree,nn,nm,ni,imn,get_source(api,source,WORKFLOW)

def source_bundle(h,source,om,im):
    if "coherent_frozen_repair_entry_v1.py" in decode(om)["files"]:
        return post_coherent_bundle(h,source,om,im)
    api=h.github();tree=tree_at(api,source);oldn=decode(om)['files'];oldi=decode(im)['files'];require(NORMAL_CHANGE<=set(oldn) and set(oldn)<=set(oldi) and INDEPENDENT_CHANGE<=set(oldi) and not ADD&set(oldi),'executor-code-old-scope')
    nn={};ni={}
    for k in set(oldi)|ADD:
        b=get_source(api,source,'deploy/contabo-datomic-pro/runtime/'+k if k=='topology_guard_wiring.py' else PATH+k)
        if k in oldn and k not in NORMAL_CHANGE|INDEPENDENT_CHANGE:require(sha(b)==oldn[k],'executor-code-normal-unchanged-source')
        if k in oldi and k not in NORMAL_CHANGE|INDEPENDENT_CHANGE:require(sha(b)==oldi[k],'executor-code-independent-unchanged-source')
        if k in set(oldn)|ADD:nn[k]=b
        ni[k]=b
    # The actual two known entry guards and mode repair must change, not a
    # generic new manifest with omitted fixes.
    require(all(sha(ni[n])!=oldi[n] for n in ('independent_recovery_entry_v1.py','independent_recovery_restore_v1.py','root_service_v2.py')),'executor-code-required-fixes')
    nm=canonical({'protocol':'odisseu-root-code-v2','files':{n:sha(b) for n,b in nn.items()}});imn=canonical({'protocol':'odisseu-independent-recovery-code-v1','files':{n:sha(b) for n,b in ni.items()}})
    return tree,nn,nm,ni,imn,get_source(api,source,WORKFLOW)

def context():
    oldraw,old,om,h,hc,a,vs,root,bp,bpin=current()
    require(old.get('recoveryProtocol') in ('runtime-incident-v1','executor-code-v1','coherent-frozen-repair-v1') and a['depth']<7,'executor-code-current-epoch')
    im=read(IC/'manifest.json',0o444);verify_bundle(IC,sha(im));en=decode(read(IB/'enrollment.json'));it=decode(read(IP/'transport-profile.json',0o444))
    require(en['profileSha256']==it['profileSha256']==sha(oldraw) and en['codeManifestSha256']==it['codeManifestSha256']==sha(im) and en['normalCodeManifestSha256']==sha(om) and en['parentRootReceiptSha256']==a['rootReceiptSha256'] and en['mode']==it['mode']=='full-recovery','executor-code-old-independent')
    from runtime_incident_resume_guard_v1 import require_resumed as incident_resumed
    from executor_code_resume_guard_v1 import require_resumed as code_resumed
    from coherent_frozen_repair_resume_guard_v1 import require_resumed as repair_resumed
    guard={'runtime-incident-v1':incident_resumed,'executor-code-v1':code_resumed,'coherent-frozen-repair-v1':repair_resumed}[old['recoveryProtocol']]
    guard(BASE,old,vs,verifier(root),en)
    j=Journal(BASE/'journal');ij=open_epoch(IB,sha(oldraw),a['rootReceiptSha256'],sha(im),previous=it.get('previousProfileSha256'),activation=a['activationCompleteSha256'] if it.get('previousProfileSha256') else None)
    return oldraw,old,om,h,hc,a,vs,root,bp,bpin,im,j,ij

def empty(j,ij,extra=()):
    require(j.locked and ij.locked and {f.name for f in j.path.iterdir()}=={'lock',*extra} and {f.name for f in ij.path.iterdir()}=={'lock','epoch-anchor.json'} and all(not any((BASE/n).iterdir()) for n in ('candidates','transactions','plans','terminal','baseline-rotations')) and not any(IN.iterdir()) and not any(II.iterdir()),'executor-code-empty-epoch')
def actual(h,j,ij,oldraw,a,bp,bpin,extra=()):
    empty(j,ij,extra);l=verify_chain(BASE,j,sha(oldraw),a,bp,bpin);require(not l['edges'] and l['current']==a['current'],'executor-code-empty-lineage');st,live=stable(h,a);return l,st,live

def derive(source,ctx,extra=()):
    oldraw,old,om,h,hc,a,vs,root,bp,bpin,im,j,ij=ctx;l,st,live=actual(h,j,ij,oldraw,a,bp,bpin,extra)
    tree,nn,nm,ni,imn,wf=source_bundle(h,source,om,im)
    ev=read(BASE/'admitted_host_v2.py',limit=1024*1024);require(sha(ev)==old['evidenceSha256'] and sha(wf)==old['workflowSha256'],'executor-code-unchanged-host-workflow')
    n={**{k:v for k,v in old.items() if k not in ('bootstrapEvidenceSha256','coldEvidenceSha256','incidentEvidenceSha256','ancestorEvidenceSha256','oldBaselineSeedSha256','frozenEvidenceSha256','normalLineageSha256','normalPriorReleaseReceiptSha256','independentCodeManifestSha256')},'recoveryProtocol':'executor-code-v1','parentRootReceiptSha256':a['rootReceiptSha256'],'parentActivationCompleteSha256':a['activationCompleteSha256'],'normalLineageSha256':l['normalLineageSha256'],'normalPriorReleaseReceiptSha256':l['normalPriorReleaseReceiptSha256'],'independentCodeManifestSha256':sha(imn),'builderTreeSha':tree};nr=canonical(n)
    b,policy=verify_enrollment(l['effectiveBaseline'],bp,bpin);nb=canonical(_signed(ENROLLMENT,{**b,'profileSha256':sha(nr)},key('baseline-signing.der').sign,bp,bpin))
    require(verify_enrollment(nb,bp,bpin)[0]=={**b,'profileSha256':sha(nr)} and {k:sha(slot_reader(h,live)(k,policy)) for k in policy.slots}==b['baselineFileHashes'],'executor-code-baseline-slot-proof')
    p={'oldProfileSha256':sha(oldraw),'parentRootReceiptSha256':a['rootReceiptSha256'],'parentActivationCompleteSha256':a['activationCompleteSha256'],'priorIdentity':a['current'],'normalLineageSha256':l['normalLineageSha256'],'normalPriorReleaseReceiptSha256':l['normalPriorReleaseReceiptSha256'],'oldNormalCodeManifestSha256':sha(om),'newNormalCodeManifestSha256':sha(nm),'oldIndependentCodeManifestSha256':sha(im),'newIndependentCodeManifestSha256':sha(imn),'oldBaselineSha256':sha(l['effectiveBaseline']),'newBaselineSha256':sha(nb),'oldBuilderTreeSha':old['builderTreeSha'],'newBuilderTreeSha':tree,'reviewedSourceSha':source,'newProfileSha256':sha(nr),'physicalEvidenceSha256':st,'unchangedKeysSha256':keys_digest(old,root,bpin),'releaseAuthority':False}
    # No circular dependency: profile committed first, then all stage bytes
    # and exact physical proof committed into the signed request.
    p['newEvidenceSha256']=evidence_digest(p,sha(hc),sha(ev))
    request(p);require(actual(h,j,ij,oldraw,a,bp,bpin,extra)[:2]==(l,st),'executor-code-review-authority-drift')
    return p,nn,nm,ni,imn,{'new-profile.json':nr,'new-host-profile.json':hc,'new-evidence.py':ev,'new-baseline.json':nb,'old-manifest.json':om,'new-manifest.json':nm}

def review(source,*,inert_only=False):
    ctx=context();j,ij=ctx[-2:]
    with j.lock(),ij.lock():
        p,nn,nm,ni,imn,s=derive(source,ctx);q=sha(canonical(p));d=folder(q)
        if not inert_only:
            require(not any(os.path.lexists(x) for x in (d,codefolder(q),icodefolder(q))),'executor-code-review-existing');d.mkdir(mode=0o700);sync(BASE);write_code(codefolder(q),nn,nm);write_code(icodefolder(q),ni,imn)
            for k,v in s.items():exclusive(d/k,v)
            exclusive(d/'review.json',canonical(p));sync(d)
        return {'reviewRequest':canonical(p).decode(),'reviewRequestSha256':q,'newBaselineEnvelope':s['new-baseline.json'].decode(),'releaseAuthority':False}

def checked(q,source,ctx,extra=()):
    d=folder(q);p,nn,nm,ni,imn,s=derive(source,ctx,extra)
    require(sha(canonical(p))==q and read(d/'review.json')==canonical(p) and all(read(d/k,limit=1024*1024)==v for k,v in s.items()) and manifest(nm,codefolder(q),0) and verify_bundle(icodefolder(q),sha(imn)),'executor-code-reviewed-source')
    return p,s

def pause(h):
    timers=(*TIMERS,*[u for u in UNIT_NAMES if u.endswith('.timer')]);subprocess.run(['/usr/bin/systemctl','stop',*timers],check=True,timeout=45,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    until=time.monotonic()+120
    while True:
        try:require(quiet(h),'executor-code-idle');return
        except Exception:
            require(time.monotonic()<until,'executor-code-timers-not-idle');time.sleep(2)

def stage(q,raw):
    ctx=context();oldraw,old,om,h,hc,a,vs,root,bp,bpin,im,j,ij=ctx;d=folder(q);owner=approval(raw,vs,clock());t=stagefolder(owner['ticket']);name='executor-code-'+owner['ticket']
    require(not os.path.lexists(t),'executor-code-stage-existing')
    with j.lock(),ij.lock():
        p,s=checked(q,owner['reviewedSourceSha'],ctx);require({k:owner[k] for k in REQUEST}==p,'executor-code-exact-owner-review');at=clock();require(owner['approvedAt']<=at<owner['expiresAt'],'executor-code-claim-expired')
        # The durable owner claim precedes any timer stop. No bot controller is
        # stopped; a failure preserves this exact claim and cannot be replayed.
        j._write(name+'-intent.json',{'approvalSha256':sha(raw),'claimedAt':at,'physicalEvidenceSha256':p['physicalEvidenceSha256'],'releaseAuthority':False},True)
        pause(h);checked(q,owner['reviewedSourceSha'],ctx,(name+'-intent.json',));require(quiet(h),'executor-code-idle-after-pause')
        r={**p,'protocol':ROOT,'kind':'root-executor-code-staged-no-release','ticket':owner['ticket'],'approvalSha256':sha(raw),'claimedAt':at,'current':p['priorIdentity']};result(r,owner);env=sign(r,ROOT,root.sign,verifier(root));t.mkdir(mode=0o700);sync(BASE)
        for k,v in {**s,'owner-approval.json':raw,'root-receipt.json':env}.items():exclusive(t/k,v)
        j._write(name+'-terminal.json',{'envelope':env.decode(),'envelopeSha256':sha(env),'releaseAuthority':False},True);sync(t)
    return envelope('release/executor-code-v1-stage',{'kind':'root-executor-code-stage-v1','receiptEnvelope':env.decode(),'newBaselineEnvelope':s['new-baseline.json'].decode()},root,clock())

def activation(ticket,raw):
    ctx=context();oldraw,old,om,h,hc,a,vs,root,bp,bpin,im,j,ij=ctx;t=stagefolder(ticket);s=stage_files(t,0);r=root_receipt(s['root-receipt.json'],verifier(root),s['owner-approval.json'],vs);q=sha(canonical({k:r[k] for k in REQUEST}));d=folder(q);name='executor-code-'+ticket
    require(r['ticket']==ticket and r['oldProfileSha256']==sha(oldraw),'executor-code-activation-profile')
    newp=decode(s['new-profile.json']);newhc=decode(s['new-host-profile.json']);require(newhc==decode(hc) and newhc['initial']==r['current'],'executor-code-activation-host')
    def verified_staged(_r,_s):return checked(q,r['reviewedSourceSha'],ctx,(name+'-intent.json',name+'-terminal.json'))[0]=={k:r[k] for k in REQUEST}
    def verify_new(s,r,archive):
        nxt=module_from(BASE/'admitted_host_v2.py',newp['evidenceSha256'],'executor_code_activated_host').Host(BASE,newp,newhc);return stable(nxt,{'current':r['current']})[0]
    c=activate(t,j,ij,base=BASE,code=CODE,config=CONFIG,new_code=codefolder(q),inbox=IN,outbox=OUT,transport_uid=pwd.getpwnam('odisseu-release-v2-transport').pw_uid,ibase=IB,icode=IC,iconfig=IP,new_icode=icodefolder(q),ii=II,io=IO,independent_uid=pwd.getpwnam('odisseu-recovery-v1-transport').pw_uid,ack_raw=raw,verify_site=vs,verify_root=verifier(root),sign_root=root.sign,verify_current=lambda:stable(h,{'current':r['current']})[0],verify_staged=verified_staged,verify_new=verify_new,quiet=lambda:quiet(h),key_digest=lambda:keys_digest(old,root,bpin),clock=clock)
    return envelope('release/executor-code-v1-complete',{'kind':'root-executor-code-complete-v1','completionEnvelope':c.decode()},root,clock())
def emit(ticket,phase):
    from prior_restore_reconciliation_v2 import signed
    t=stagefolder(ticket);root=key('root-signing.der');vr=verifier(root)
    if phase=='stage':
        raw=read(t/'root-receipt.json');r=signed(raw,ROOT,vr);require(r['ticket']==ticket and sha(read(t/'new-baseline.json'))==r['newBaselineSha256'],'executor-code-relay-stage');return envelope('release/executor-code-v1-stage',{'kind':'root-executor-code-stage-v1','receiptEnvelope':raw.decode(),'newBaselineEnvelope':read(t/'new-baseline.json').decode()},root,clock())
    from executor_code_transition_v1 import COMPLETE
    require(phase=='complete','executor-code-relay-phase');raw=read(t/'activation.complete');c=signed(raw,COMPLETE,vr);require(c['ticket']==ticket and c['releaseAuthority'] is False,'executor-code-relay-complete');return envelope('release/executor-code-v1-complete',{'kind':'root-executor-code-complete-v1','completionEnvelope':raw.decode()},root,clock())

def resume_timers(ticket,raw):
    t=stagefolder(ticket);s=stage_files(t,0);oldraw,old,om,h,hc,a,vs,root,bp,bpin=current();e=decode(read(IB/'enrollment.json'));it=decode(read(IP/'transport-profile.json',0o444));c=read(t/'activation.complete');ackraw=read(t/'site-activation-ack.json');p=resume(raw,pinned_ed25519_verifier(e['siteSPKI'],e['sitePin']),c,verifier(root),ackraw,vs,s['root-receipt.json'],s['owner-approval.json'],clock())
    require(p['ticket']==ticket and p['newProfileSha256']==sha(oldraw)==a['profileSha256']==e['profileSha256']==it['profileSha256'] and p['rootReceiptSha256']==a['rootReceiptSha256']==e['parentRootReceiptSha256'] and p['activationCompleteSha256']==a['activationCompleteSha256'] and sha(om)==p['newNormalCodeManifestSha256']==e['normalCodeManifestSha256'] and p['newIndependentCodeManifestSha256']==e['codeManifestSha256']==it['codeManifestSha256'] and keys_digest(old,root,bpin)==p['unchangedKeysSha256'],'executor-code-resume-epoch')
    verify_bundle(IC,p['newIndependentCodeManifestSha256']);open_epoch(IB,sha(oldraw),a['rootReceiptSha256'],e['codeManifestSha256'],previous=p['oldProfileSha256'],activation=a['activationCompleteSha256']);quiet(h);stable(h,a)
    from systemd_executor_guard_v1 import static_unit
    for n in (*TIMERS,*SERVICES,*UNIT_NAMES):
        row=static_unit(n,UNITS/n,runner=h.call);require(row['DropInPaths']=='' and row['FragmentPath']==str(UNITS/n) and row['ActiveState'] in ('inactive','failed'),'executor-code-resume-unit')
        if n.endswith('.timer'):require(row['Unit']==n.removesuffix('.timer')+'.service' and row['ActiveState']=='inactive','executor-code-resume-timer')
        else:
            role='root' if '-root.service' in n else 'transport';independent=n.startswith('odisseu-independent-');exe='/opt/odisseu-independent-recovery-code-v1/independent_recovery_entry_v1.py' if independent else '/opt/odisseu-contabo-release-code-v2/entry_v2.py';user='root' if role=='root' else 'odisseu-recovery-v1-transport' if independent else 'odisseu-release-v2-transport'
            require(row['ExecStartPre']==row['ExecStartPost']=='' and row['MainPID']=='0' and row['ExecStart'].count('argv[]=')==1 and re.search(r'argv\[\]=/usr/bin/python3 -I -B '+re.escape(exe)+' '+role+r' ;',row['ExecStart']) and (row['User']==user or role=='root' and not independent and row['User']==''),'executor-code-resume-execstart')
    require(not any(os.path.lexists(t/n) for n in ('resume.intent','resume.complete')),'executor-code-resume-attempt');exclusive(t/'resume.intent',canonical({'permissionSha256':sha(raw),'claimedAt':clock(),'releaseAuthority':False}));sync(t);require(clock()<p['expiresAt'],'executor-code-resume-expired');timers=(*TIMERS,*[x for x in UNIT_NAMES if x.endswith('.timer')]);subprocess.run(['/usr/bin/systemctl','start',*timers],check=True,timeout=30,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);require(all(h.call(['/usr/bin/systemctl','is-active',n]).strip()==b'active' for n in timers),'executor-code-resume-timers');stable(h,a);exclusive(t/'resume.complete',canonical({'permissionSha256':sha(raw),'timers':list(timers),'releaseAuthority':False}));sync(t);return True
