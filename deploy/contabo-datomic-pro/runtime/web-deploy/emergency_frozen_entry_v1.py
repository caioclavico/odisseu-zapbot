"""Fixed owner-run frozen supervisor replacement. No invocation on import.
All physical writes require verified distinct signed owner authority and both
local journal locks. No generic candidate plan, no retry or deploy operation.
"""
import os,pathlib,time,subprocess,copy
from plan_contract import canonical,decode,require,sha,matches,HEX40,HEX64,TICKET,pinned_ed25519_verifier
from candidate_builder import exclusive,sync,LocalDocker
from prior_restore_activation_v2 import exact,manifest,inventory
from repeated_recovery_entry_v3 import read,key,pub,verifier,get_source,tree_at
from recovery_bootstrap_entry_v4 import current,write_code
from runtime_incident_entry_v1 import quiet,keys_digest
from recovery_bootstrap_installer_v4 import BASE as IB,CODE as IC,CONFIG as IP,IN as II,verify_bundle
from entry_v2 import BASE,CODE,IN
from executor_code_entry_v1 import context as old_context,pause,empty,POST_COHERENT_OLD
from emergency_frozen_authority_v1 import PROTOCOL,O_FIELDS,EVIDENCE,OWNER,observe,approval,FrozenPromotion
from emergency_frozen_transition_v1 import IMAGE_DOMAIN,PREPARED,sign,prepared
from emergency_witness_image_v1 import BASE_SOURCE,FIXED_SOURCE,BASE_IMAGE,OLD,NEW,FIELDS,BASE_TAG,verify_review,validate_result
from emergency_supervisor_provenance_v1 import verify as verify_supervisor,ZIP_SHA
from emergency_frozen_profile_v1 import derive
from github_node_provenance_v2 import WORKFLOW,BUILDER_PATH
from github_node_pack_v2 import verify_enrollment
from node_readmit_staged_v2 import stage_node,stopped,SECCOMP
from claim_promotion_v2 import promote,Paths,PhysicalInventoryVerifier
from stage_code_v2 import render
from root_node_controls_v2 import roles,TIMER
from admitted_host_v2 import ROOT,CUT,module_from,code_bytes
from lifecycle_v2 import covers
PATH='/'.join(BUILDER_PATH)+'/'
NORMAL_ADD={'emergency_frozen_authority_v1.py','emergency_frozen_transition_v1.py','emergency_witness_image_v1.py','emergency_frozen_resume_guard_v1.py'}
INDEPENDENT_ADD=NORMAL_ADD|{'emergency_supervisor_provenance_v1.py','emergency_frozen_profile_v1.py','emergency_frozen_activation_v1.py','emergency_frozen_entry_v1.py','emergency_executor_provenance_v1.py','emergency_frozen_phase_v1.py'}
NORMAL_CHANGE=set(POST_COHERENT_OLD)|{'entry_v2.py','machine_v2.py','prior_restore_relay_v2.py','node_readmit_staged_v2.py'}
INDEPENDENT_CHANGE=NORMAL_CHANGE|{'independent_recovery_entry_v1.py'}
REQ=O_FIELDS-{'action','ticket','approvedAt','expiresAt'}

def clock():return int(time.time())
def folder(q):require(matches(HEX64,q),'emergency-review-digest');return BASE/('emergency-witness-review-'+q)
def normal_folder(q):return CODE.with_name(CODE.name+'-emergency-'+q)
def independent_folder(q):return IC.with_name(IC.name+'-emergency-'+q)
def stagefolder(t):require(matches(TICKET,t),'emergency-ticket');return BASE/('prior-recovery-stage-'+t)

def source_bundle(h,source,om,im):
    api=h.github();tree=tree_at(api,source);on=decode(om)['files'];oi=decode(im)['files']
    require(set(on)<=set(oi) and all(on[k]==oi[k] for k in on) and all(on.get(k)==v for k,v in POST_COHERENT_OLD.items()) and NORMAL_CHANGE<=set(on) and INDEPENDENT_CHANGE<=set(oi) and not INDEPENDENT_ADD&set(oi),'emergency-exact-old-manifest')
    ni={}
    for n in set(oi)|INDEPENDENT_ADD:
        b=get_source(api,source,'deploy/contabo-datomic-pro/runtime/'+n if n=='topology_guard_wiring.py' else PATH+n)
        if n in oi:require((sha(b)!=oi[n]) if n in INDEPENDENT_CHANGE else (sha(b)==oi[n]),'emergency-executor-source-scope')
        ni[n]=b
    nn={n:ni[n] for n in set(on)|NORMAL_ADD};nm=canonical({'protocol':'odisseu-root-code-v2','files':{n:sha(b) for n,b in nn.items()}});imn=canonical({'protocol':'odisseu-independent-recovery-code-v1','files':{n:sha(b) for n,b in ni.items()}})
    return tree,nn,nm,ni,imn,get_source(api,source,WORKFLOW)

def review(source,supervisor_zip,executor_zip):
    from emergency_executor_provenance_v1 import verify as verify_executor
    """Only after separately authenticated official executor artifact gate.
    verify_executor is supplied by the pinned owner package, never Site input.
    """
    ctx=old_context();raw,p,m,h,hc,parent,vs,root,bp,bpin,im,j,ij=ctx
    require(p['recoveryProtocol']=='coherent-frozen-repair-v1' and parent['depth']==6,'emergency-exact-parent')
    # Read-only while timers may be waiting. Both journals locked, no active
    # operation or inbox; physical data holders are already frozen.
    with j.lock(),ij.lock():
        empty(j,ij);baseline=read(BASE/'public-baseline.json');b,_=verify_enrollment(baseline,bp,bpin);require(b['profileSha256']==sha(raw) and b['previousSourceSha']==BASE_SOURCE,'emergency-baseline-prior')
        record=decode(read(BASE/'prior-recovery.json'));old_ready=decode(decode(record['rootReceiptEnvelope'].encode())['payload'].encode());require(sha(record['rootReceiptEnvelope'].encode())==parent['rootReceiptSha256'] and old_ready['current']==parent['current'],'emergency-parent-floor')
        def inert():empty(j,ij);return True
        ev,x=observe(h,parent,sha(raw),sha(m),sha(im),old_ready['checkpoint'],inert,j,ij,clock);er=sign(ev,EVIDENCE,root.sign,verifier(root))
        sup,proof=verify_supervisor(supervisor_zip,h.github());tree,nn,nm,ni,imn,wf=source_bundle(h,source,m,im)
        require(verify_executor(executor_zip,h.github(),source,tree,nn,ni) is True and sha(wf)==p['workflowSha256'],'emergency-reviewed-executor-artifact')
        req={'protocol':PROTOCOL,'priorSourceSha':BASE_SOURCE,'reviewedSourceSha':FIXED_SOURCE,'version':'v0.24.5','oldNodeImage':BASE_IMAGE,'oldSupervisorSha256':OLD,'newSupervisorSha256':NEW,'profileSha256':sha(raw),'claimSha256':x['identity']['claimSha256'],'enrollmentSha256':x['identity']['enrollmentSha256'],'topologySha256':x['identity']['topologySha256'],'parentRootReceiptSha256':parent['rootReceiptSha256'],'parentActivationCompleteSha256':parent['activationCompleteSha256'],'frozenEvidenceSha256':sha(er),'artifactSha256':ZIP_SHA,'releaseAuthority':False,'oldBaselineSha256':sha(baseline),'oldBuilderTreeSha':p['builderTreeSha'],'reviewedExecutorSourceSha':source,'reviewedBuilderTreeSha':tree,'reviewedExecutorArtifactSha256':sha(executor_zip),'newNormalCodeManifestSha256':sha(nm),'newIndependentCodeManifestSha256':sha(imn)}
        require(set(req)==REQ,'emergency-review-request');q=sha(canonical(req));d=folder(q);require(not any(os.path.lexists(v) for v in (d,normal_folder(q),independent_folder(q))),'emergency-review-existing')
        d.mkdir(mode=0o700);sync(BASE);write_code(normal_folder(q),nn,nm);write_code(independent_folder(q),ni,imn)
        for n,v in {'request.json':canonical(req),'frozen-evidence.json':er,'supervisor.zip':supervisor_zip,'executor.zip':executor_zip}.items():exclusive(d/n,v)
        sync(d);return {'reviewRequest':canonical(req).decode(),'reviewRequestSha256':q,'frozenEvidenceEnvelope':er.decode(),'releaseAuthority':False}

def prepare(q,owner_raw):
    from emergency_executor_provenance_v1 import verify as verify_executor
    """After exact owner stage consent only: pause executors, verify frozen
    source and image, first native read, inert stopped new holder + claim CAS.
    No controller/application start. Original physical evidence is durable.
    """
    from emergency_witness_image_v1 import build_exact
    from emergency_frozen_authority_v1 import evidence,PHASE
    from emergency_frozen_transition_v1 import image
    from coherent_frozen_runtime_v2 import storage_identity
    d=folder(q);req=decode(read(d/'request.json'));require(sha(canonical(req))==q,'emergency-review-digest');er=read(d/'frozen-evidence.json')
    ctx=old_context();raw,p,m,h,hc,parent,vs,root,bp,bpin,im,j,ij=ctx;rv=verifier(root)
    with j.lock(),ij.lock():
        empty(j,ij);o,e=approval(owner_raw,vs,er,rv,clock());require({k:o[k] for k in REQ}==req,'emergency-exact-owner-review')
        def before():empty(j,ij);return True
        observed,x=observe(h,parent,sha(raw),sha(m),sha(im),e['checkpointFloor'],before,j,ij,clock);require(all(observed[k]==e[k] for k in e if k!='observedAt'),'emergency-frozen-evidence-drift')
        sv=read(d/'supervisor.zip',limit=32768);exzip=read(d/'executor.zip',limit=16*1024*1024);new,sourceproof=verify_supervisor(sv,h.github());old=get_source(h.github(),BASE_SOURCE,'src/js/runtime/contabo-supervised-node.cjs')
        tree,nn,nm,ni,imn,wf=source_bundle(h,o['reviewedExecutorSourceSha'],m,im);require(tree==o['reviewedBuilderTreeSha'] and sha(nm)==o['newNormalCodeManifestSha256'] and sha(imn)==o['newIndependentCodeManifestSha256'] and sha(exzip)==o['reviewedExecutorArtifactSha256'] and verify_executor(exzip,h.github(),o['reviewedExecutorSourceSha'],tree,nn,ni) is True and manifest(nm,normal_folder(q),0) and verify_bundle(independent_folder(q),sha(imn)),'emergency-prepared-code-scope')
        require(sha(wf)==p['workflowSha256'] and sha(read(BASE/'public-baseline.json'))==o['oldBaselineSha256'],'emergency-old-profile-pins')
        name='emergency-witness-'+o['ticket'];t=stagefolder(o['ticket']);a=BASE/name;require(not any(os.path.lexists(y) for y in (a,t)),'emergency-attempt-exists')
        at=clock();require(approval(owner_raw,vs,er,rv,at)==(o,e),'emergency-claim-window');j._write(name+'-intent.json',{'approvalSha256':sha(owner_raw),'claimedAt':at,'frozenEvidenceSha256':sha(er),'releaseAuthority':False},True)
        pause(h);require(quiet(h),'emergency-idle');subprocess.run(['/usr/bin/systemctl','stop',TIMER],check=True,timeout=30,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        a.mkdir(mode=0o700);sync(BASE);exclusive(a/'owner-approval.json',owner_raw);exclusive(a/'frozen-evidence.json',er);sync(a)
        app=roles(x['top']);storage=e['storageContinuitySha256']
        def physical():
            require(quiet(h) and h.c.read_root_claim()==x['claim'] and storage_identity(h,x['top'])==storage and h.verify_frozen(x)==app and not os.path.lexists(x['stage']/'REVOKED'),'emergency-build-frozen');require(h.source(x)==x['source'],'emergency-source-drift');return True
        imresult=build_exact(a,{k:o[k] for k in FIELDS},old,new,h.docker,physical)
        ibody={**imresult,'protocol':IMAGE_DOMAIN,'kind':'root-emergency-supervisor-only-image-verified','ticket':o['ticket'],'ownerApprovalSha256':sha(owner_raw),'frozenEvidenceSha256':sha(er),'artifactSha256':sha(sv)};iraw=sign(ibody,IMAGE_DOMAIN,root.sign,rv);image(iraw,rv,owner_raw,o);exclusive(a/'image-proof.json',iraw)
        # Exact authorized old stage revocation after actual physical fence;
        # never invent an earlier normal drain or terminal receipt.
        physical();exclusive(a/'old-stage-revocation.intent',canonical({'stage':x['stage'].name,'frozenEvidenceSha256':sha(er),'releaseAuthority':False}));exclusive(x['stage']/'REVOKED',b'authorized root lifecycle maintenance\n');sync(x['stage']);sync(a)
        h.staged_top=lambda _:None
        def native():
            # Observer is exact prior stopped holder. Even a warmup failure
            # before Host.scan's own finally must stop just that observer.
            reader=x['top']['roles']['native-reader'];cid=reader['id'];require(stopped(h.docker.inspect('container',cid)),'emergency-native-reader-precondition')
            try:return h.scan(x)
            finally:
                rr=h.docker.inspect('container',cid);require(rr['Id']==cid and rr['Image']==reader['image_id'],'emergency-native-reader-postcondition')
                if rr['State']['Running']:h.h._stop_exact(x['top'],'native-reader')
        cached=h.cached_checkpoint;h.cached_checkpoint=lambda *args,**kwargs:None
        exclusive(a/'native-checkpoint.intent',canonical({'priorIdentity':x['identity'],'checkpointFloor':e['checkpointFloor'],'releaseAuthority':False}));fresh=native();h.cached_checkpoint=cached;cp=fresh['checkpoint'];require(covers(cp,e['checkpointFloor']) and storage_identity(h,x['top'])==storage,'emergency-native-checkpoint');exclusive(a/'native-checkpoint.json',canonical({'checkpoint':cp,'receiptSha256':fresh['receiptSha256'],'releaseAuthority':False}))
        cap=FrozenPromotion(owner_raw,vs,er,rv,clock,iraw,cp);plan=cap.plan;exclusive(a/'emergency-plan.json',canonical(plan));sync(a)
        staged=a/'staged';staged.mkdir(mode=0o700)
        def journal_guard(pl,phase):return j.locked and ij.locked and phase==PHASE and cap.check(pl) and j._checked(name+'-intent.json')['approvalSha256']==sha(owner_raw) and quiet(h)
        def stage_observe():
            require(journal_guard(plan,PHASE) and h.c.read_root_claim()==x['claim'] and storage_identity(h,x['top'])==storage and h.marker_frozen() and h.node_quiescent() and h.service()['ActiveState']=='inactive' and not os.path.lexists(ROOT/'witness-public'/'frame.edn'),'emergency-stage-frozen')
            return {'source':h.source(x),'controllerInactive':True,'frameAbsent':True,'fenceVerified':True,**{k:x['identity'][k] for k in ('topologySha256','claimSha256','enrollmentSha256')},'holdersStopped':app}
        inventory_verifier=PhysicalInventoryVerifier(h.t,x['top'],x['claim'])
        def stage_inventory(top,old_node):
            import uuid
            c=copy.deepcopy(x['claim']['claim']);c.update(topology_sha256=sha(canonical(top)),instance_id=str(uuid.uuid4()),lease_id=str(uuid.uuid4()));rc={'status':'CLAIMED_NO_AUTHORITY','claim':c,'sha256':sha(h.c._canonical(c))};return inventory_verifier(top,rc,old_node)
        def seccomp(path,options):return code_bytes(pathlib.Path(path),h.cfg['seccompSha256']) is not None and sha(canonical(options))==h.cfg['seccompOptionsSha256']
        stage_node(plan,x['top'],staged,stage_observe,h.cfg['sourceExpected'],h.docker,stage_inventory,lambda *args:False,seccomp,emergency=cap)
        top=decode(read(staged/'candidate-topology.json',limit=1024*1024));h.staged_top=lambda _:top
        template=h.cfg['template'];code=render(a,BASE/'templates',template['hashes'],plan,template['stage'],template['status'],template['priorClaim'],template['priorBases'],{k+'-db-basis':cp['basis'][k] for k in ('pokemon','platform')},template['frozenMarker']);stage=a/code['stage']
        def observe_stopped():return {'controllerInactive':True,'frameAbsent':True,'writerFrozen':True,'nodeQuiescent':True,'holdersStopped':h.verify_frozen(x,allow_staged=True)}
        def native_observe():
            row=native();return {k:row[k] for k in ('checkpoint','nativeIds','receiptSha256')}
        def historical(pins,ret):
            mod=x['steady'] if pins==x['pins'] else module_from(stage/'controller.py',code['stageHashes']['controller.py'],'emergency_new_steady');mod.require_code();return mod.historical_closure(h.h,pins,ret)['status']=='SOURCE_FENCED_AND_IMPORT_PARITY_VERIFIED_NO_AUTHORITY'
        digest=promote(plan,cp,Paths.production(),a/'promotion',stage,staged,x['stage'],h.cfg['sourceExpected'],lambda:h.source(x),observe_stopped,native_observe,h.c,h.docker,inventory_verifier,journal_guard,historical,h.cfg['probeSha256'],emergency=cap)
        return finish_prepared(q,ctx,locked=True)

def finish_prepared(q,ctx=None,*,locked=False):
    """Owner-invoked continuation ONLY after an exact completed promotion.
    No image rebuild, native scan, holder removal, claim rotation or start.
    Existing partial stage bytes must match the same deterministic receipt.
    """
    import contextlib
    from emergency_frozen_transition_v1 import image
    from emergency_frozen_authority_v1 import evidence
    from coherent_frozen_runtime_v2 import storage_identity
    from claim_promotion_v2 import pin_edn
    d=folder(q);req=decode(read(d/'request.json'));require(sha(canonical(req))==q,'emergency-finish-review')
    if ctx is None:ctx=old_context()
    raw,p,m,h,hc,parent,vs,root,bp,bpin,im,j,ij=ctx;rv=verifier(root)
    with contextlib.ExitStack() as locks:
        if not locked:locks.enter_context(j.lock());locks.enter_context(ij.lock())
        require(j.locked and ij.locked and quiet(h),'emergency-finish-locks')
        # Exact single journal claim determines the ticket; no scan of old
        # epochs/attempts and no continuation of an unclaimed review.
        rows=[f for f in j.path.iterdir() if f.name.startswith('emergency-witness-') and f.name.endswith('-intent.json')];require(len(rows)==1,'emergency-finish-single-claimed-intent');ticket=rows[0].name.removeprefix('emergency-witness-').removesuffix('-intent.json');require(matches(TICKET,ticket),'emergency-finish-ticket');name='emergency-witness-'+ticket;a=BASE/name;t=stagefolder(ticket)
        owner_raw=read(a/'owner-approval.json');er=read(a/'frozen-evidence.json');iraw=read(a/'image-proof.json');intent=j._checked(name+'-intent.json');at=intent['claimedAt'];o,e=approval(owner_raw,vs,er,rv,at);require(o['ticket']==ticket and {k:o[k] for k in REQ}==req and intent=={'approvalSha256':sha(owner_raw),'claimedAt':at,'frozenEvidenceSha256':sha(er),'releaseAuthority':False},'emergency-finish-owner-claim')
        ibody=image(iraw,rv,owner_raw,o);native=decode(read(a/'native-checkpoint.json'));cp=native['checkpoint'];cap=FrozenPromotion(owner_raw,vs,er,rv,lambda:at,iraw,cp);plan=cap.plan;require(read(a/'emergency-plan.json')==canonical(plan),'emergency-finish-plan')
        promo=a/'promotion';done_raw=read(promo/'completed-no-release.json');done=decode(done_raw);require(done['status']=='NODE_SUCCESSOR_READMITTED_NO_RELEASE' and done['checkpoint']==cp and done['releaseAuthority'] is False,'emergency-finish-completed-only')
        oldtop=decode(read(promo/'original-topology',limit=1024*1024));top=decode(read(promo/'candidate-topology.json',limit=1024*1024));require(sha(canonical(oldtop))==e['priorIdentity']['topologySha256'] and sha(canonical(top))==done['newTopologySha256'],'emergency-finish-topology')
        newclaim=h.c.read_root_claim();require(newclaim==decode(read(promo/'candidate-claim.json')) and newclaim['sha256']==done['newClaimSha256'] and h.h._read(ROOT/'topology.json',done['newTopologySha256'])==top and read(ROOT/'witness-public'/'pins.edn',0o444)==pin_edn(h.c.witness_pins(newclaim)),'emergency-finish-live-claim')
        dest=CUT/('release-'+sha(canonical(plan)));rr=decode(read(dest/'readmission.json'));en=h.h._read(CUT/'enrollment.json');require(sha(canonical(en))==rr['enrollmentSha256'] and en['claimSha256']==newclaim['sha256'] and en['topologySha256']==done['newTopologySha256'] and en['releaseAuthority'] is False and not any(os.path.lexists(p) for p in (dest/'REVOKED',ROOT/'witness-public'/'frame.edn',ROOT/'node-release'/'release.json',CUT/'release-attempt.json')),'emergency-finish-prepared-not-started')
        require(storage_identity(h,top)==e['storageContinuitySha256'] and h.service()['ActiveState']=='inactive' and h.marker_frozen() and h.node_quiescent() and h.t.verify_local_preflight(top,'prepared')['status']=='TOPOLOGY_VERIFIED_NO_AUTHORITY','emergency-finish-frozen')
        code=decode(read(a/dest.name/'stage-code.json'));require(all(sha(read(dest/n,limit=1024*1024))==v for n,v in code['stageHashes'].items()) and rr['releaseProofSha256']==code['stageHashes']['prove-release.py'] and rr['controllerSha256']==code['stageHashes']['controller.py'],'emergency-finish-stage-code')
        steady=module_from(dest/'controller.py',rr['controllerSha256'],'emergency_finish_steady');steady.require_code();h.source({'steady':steady});steady.historical_closure(h.h,h.c.witness_pins(newclaim),h.h._read(dest/'retirement.json'))
        nm=exact(normal_folder(q)/'manifest.json',0,0o444);imn=exact(independent_folder(q)/'manifest.json',0,0o444);require(sha(nm)==o['newNormalCodeManifestSha256'] and sha(imn)==o['newIndependentCodeManifestSha256'] and manifest(nm,normal_folder(q),0) and verify_bundle(independent_folder(q),sha(imn)),'emergency-finish-manifest')
        # Old exporter remains unmodified until signed START and actual READY.
        oldexporter=exact(pathlib.Path('/opt/odisseu-site-telemetry-v1/exporter.py'),0,0o600,1024*1024);wf=get_source(h.github(),o['reviewedExecutorSourceSha'],WORKFLOW)
        cur,files=derive(raw,hc,read(BASE/'public-baseline.json'),oldexporter,oldtop,top,{**rr,'newClaimSha256':newclaim['sha256']},plan,o,e,ibody,nm,imn,read(BASE/'admitted_host_v2.py',limit=1024*1024),wf,key('baseline-signing.der').sign,bp,bpin)
        maint={'current':cur,'checkpoint':cp,'promotionSha256':sha(done_raw),'physicalArchiveSha256':inventory(promo,0),'nativeCheckpointSha256':sha(read(a/'native-checkpoint.json')),'releaseAuthority':False}
        body={**{k:o[k] for k in O_FIELDS-{'protocol','action','approvedAt','expiresAt'}},'protocol':PREPARED,'kind':'root-emergency-supervisor-image-readmitted-frozen','approvalSha256':sha(owner_raw),'claimedAt':at,'oldProfileSha256':sha(raw),'current':cur,'checkpoint':cp,'stage':dest.name,'startSha256':sha(read(dest/'start-frozen.py',limit=1024*1024)),'releaseProofSha256':rr['releaseProofSha256'],'controllerSha256':rr['controllerSha256'],'sealSha256':sha(read(dest/'seal.json')),'maintenanceEvidenceSha256':sha(canonical(maint)),'imageReceiptSha256':sha(iraw),'oldNodeId':e['nodeId'],'newNodeId':rr['newNode'],'newNodeImage':rr['nodeImage'],'newProfileSha256':sha(files['new-profile.json']),'newBaselineSha256':sha(files['new-baseline.json']),'newHostProfileSha256':sha(files['new-host-profile.json']),'newExporterSha256':sha(files['exporter-next.py']),'unchangedKeysSha256':keys_digest(p,root,bpin)}
        env=sign(body,PREPARED,root.sign,rv);require(prepared(env,rv,owner_raw,vs,er,iraw)==body,'emergency-finish-signed')
        expected={**files,'owner-approval.json':owner_raw,'frozen-evidence.json':er,'image-proof.json':iraw,'prepared-receipt.json':env,'maintenance-evidence.json':canonical(maint),'old-manifest.json':m}
        if not os.path.lexists(t):t.mkdir(mode=0o700);sync(BASE)
        require(set(x.name for x in t.iterdir())<=set(expected),'emergency-finish-no-start-or-foreign-stage')
        for n,v in expected.items():
            if os.path.lexists(t/n):require(read(t/n,limit=16*1024*1024)==v,'emergency-finish-stage-file-conflict')
            else:exclusive(t/n,v)
        sync(t);row={'envelope':env.decode(),'envelopeSha256':sha(env),'releaseAuthority':False}
        if os.path.lexists(j.path/(name+'-prepared.json')):require(j._checked(name+'-prepared.json')==row,'emergency-finish-prepared-conflict')
        else:j._write(name+'-prepared.json',row,True)
        return {'preparedReceiptEnvelope':env.decode(),'newBaselineEnvelope':files['new-baseline.json'].decode(),'frozenEvidenceEnvelope':er.decode(),'imageProofEnvelope':iraw.decode(),'releaseAuthority':False}

def staged_context(ticket):
    from repeated_recovery_archive_v3 import parent_chain
    from emergency_frozen_authority_v1 import evidence
    from phase_journal import Journal
    from independent_epoch_journal_v1 import open_epoch
    t=stagefolder(ticket);raw=read(BASE/'profile.json');old=decode(raw);om=read(CODE/'manifest.json',0o444);manifest(om,CODE,0)
    root=key('root-signing.der');rv=verifier(root);vs=pinned_ed25519_verifier(old['siteSPKI'],old['siteKeySha256']);bp,bpin=pub(key('baseline-signing.der'));parent=parent_chain(BASE,BASE,vs,rv,full=False,installed_manifest=om,baseline_public=bp,baseline_pin=bpin)
    o=read(t/'owner-approval.json');er=read(t/'frozen-evidence.json');ir=read(t/'image-proof.json');pr=read(t/'prepared-receipt.json');r=prepared(pr,rv,o,vs,er,ir);e=evidence(er,rv,r['claimedAt'])
    require(r['ticket']==ticket and sha(raw)==r['profileSha256']==parent['profileSha256'] and parent['current']==e['priorIdentity'] and parent['rootReceiptSha256']==r['parentRootReceiptSha256'] and parent['activationCompleteSha256']==r['parentActivationCompleteSha256'] and sha(om)==e['rootManifestSha256'],'emergency-staged-parent')
    nr=read(t/'new-profile.json');np=decode(nr);hcraw=read(t/'new-host-profile.json');hc=decode(hcraw);ev=read(t/'new-evidence.py',limit=1024*1024);nb=read(t/'new-baseline.json')
    require(sha(nr)==r['newProfileSha256'] and sha(hcraw)==r['newHostProfileSha256']==np['hostProfileSha256'] and sha(ev)==np['evidenceSha256']==old['evidenceSha256'] and sha(nb)==r['newBaselineSha256'] and hc['initial']==r['current'] and hc['initialStage']==r['stage'] and hc['initialExporterSha256']==r['newExporterSha256'],'emergency-staged-profile')
    ob=read(BASE/'public-baseline.json');require(sha(ob)==r['oldBaselineSha256'] and verify_enrollment(nb,bp,bpin)[0]=={**verify_enrollment(ob,bp,bpin)[0],'profileSha256':r['newProfileSha256'],'previousSourceSha':FIXED_SOURCE},'emergency-staged-baseline')
    maint=decode(read(t/'maintenance-evidence.json'));a=BASE/('emergency-witness-'+ticket);require(sha(canonical(maint))==r['maintenanceEvidenceSha256'] and maint['current']==r['current'] and maint['checkpoint']==r['checkpoint'] and inventory(a/'promotion',0)==maint['physicalArchiveSha256'] and sha(read(a/'native-checkpoint.json'))==maint['nativeCheckpointSha256'] and sha(read(a/'promotion'/'completed-no-release.json'))==maint['promotionSha256'],'emergency-staged-physical-archive')
    h=module_from(t/'new-evidence.py',sha(ev),'emergency_staged_host').Host(BASE,np,hc);require(quiet(h) and keys_digest(old,root,bpin)==r['unchangedKeysSha256'],'emergency-staged-quiet')
    im=read(IC/'manifest.json',0o444);verify_bundle(IC,sha(im));it=decode(read(IP/'transport-profile.json',0o444));require(sha(im)==e['independentManifestSha256'] and it['profileSha256']==sha(raw),'emergency-staged-independent')
    j=Journal(BASE/'journal');ij=open_epoch(IB,sha(raw),parent['rootReceiptSha256'],sha(im),previous=it.get('previousProfileSha256'),activation=parent['activationCompleteSha256']);return t,o,er,ir,pr,r,e,np,h,parent,vs,root,bp,bpin,j,ij

def start_prior(ticket,start_raw):
    from emergency_frozen_transition_v1 import start,READY,ready
    from guarded_runtime_adapter_v1 import FixedRuntime,run
    from recovery_bootstrap_entry_v4 import stable
    from repeated_recovery_entry_v3 import slot_reader
    from root_node_controls_v2 import HostPins,LinuxOps,repin_telemetry
    from coherent_frozen_runtime_v2 import storage_identity
    t,o,er,ir,pr,r,e,np,h,parent,vs,root,bp,bpin,j,ij=staged_context(ticket);rv=verifier(root);a=BASE/('emergency-witness-'+ticket);name='emergency-witness-'+ticket
    with j.lock(),ij.lock():
        owner=start(start_raw,vs,pr,rv,o,er,ir,clock());require(quiet(h) and {x.name for x in j.path.iterdir()}=={'lock',name+'-intent.json',name+'-prepared.json'} and {x.name for x in ij.path.iterdir()}=={'lock','epoch-anchor.json'},'emergency-start-journals')
        require(j._checked(name+'-prepared.json')['envelopeSha256']==sha(pr) and not any(os.path.lexists(t/n) for n in ('start.intent','start-approval.json','ready-receipt.json')),'emergency-start-no-repeat')
        x=h.context();require(x['identity']==r['current'] and x['stage'].name==r['stage'] and sha(read(x['stage']/'seal.json'))==r['sealSha256'] and sha(read(x['stage']/'start-frozen.py',limit=1024*1024))==r['startSha256'] and x['receipt']['releaseProofSha256']==r['releaseProofSha256'] and x['receipt']['controllerSha256']==r['controllerSha256'] and storage_identity(h,x['top'])==e['storageContinuitySha256'] and h.verify_frozen(x)==roles(x['top']),'emergency-start-exact-frozen')
        adapter=FixedRuntime.__new__(FixedRuntime);adapter.h=h;adapter.j=j;adapter.a=a;adapter.prior=e['priorIdentity'];adapter.current=r['current'];adapter.top=x['top'];adapter.dest=x['stage'];adapter.nr=x['claim'];adapter.rr=x['receipt'];adapter.startsha=r['startSha256'];adapter.ret=x['retirement'];adapter.cp=r['checkpoint'];adapter.new_t=h.t;adapter.quiet=lambda:quiet(h)
        oldhc=decode(read(BASE/'host-profile.json'));S=pathlib.Path('/opt/odisseu-site-telemetry-v1');orig=exact(S/'exporter.py',0,0o600,1024*1024);require(sha(orig)==oldhc['initialExporterSha256'],'emergency-start-old-exporter');adapter.old_exporter=sha(orig);adapter.pre_release()
        at=clock();require(start(start_raw,vs,pr,rv,o,er,ir,at)==owner,'emergency-start-window');exclusive(t/'start.intent',canonical({'approvalSha256':sha(start_raw),'preparedReceiptSha256':sha(pr),'claimedAt':at,'releaseAuthority':False}));exclusive(t/'start-approval.json',start_raw);sync(t)
        phases=[];exclusive(t/'frozen.intent',canonical({'phase':'frozen','identity':r['current'],'releaseAuthority':False}));fr=adapter.frozen(owner,None,at);exclusive(t/'frozen.complete',canonical(fr));sync(t);phases.append(fr)
        exclusive(t/'prior-ready.intent',canonical({'phase':'prior-ready','identity':r['current'],'releaseAuthority':False}));adapter.pre_release();run(x['stage']/'prove-release.py',['prove',r['current']['enrollmentSha256']],rb'^FROZEN_WRITER_HEALTHY_NODE_CHILD_ABSENT [a-f0-9]{64}$',120,a/'fresh-release-proof.log');adapter.pre_release();out=run(x['stage']/'prove-release.py',['release',r['current']['enrollmentSha256']],rb'^NODE_RELEASE_MARKER_PUBLISHED$',350,a/'prior-release.log')
        return finish_ready(ticket,locked_context=(t,o,er,ir,pr,r,e,np,h,parent,vs,root,bp,bpin,j,ij))

def finish_ready(ticket,locked_context=None):
    """Explicit continuation after actual sealed release marker, never
    execute start or prove-release again. The already durable root fresh
    proof plus current independent physical READY is the completion evidence.
    """
    import contextlib
    from emergency_frozen_transition_v1 import start,READY,ready
    from guarded_runtime_adapter_v1 import FixedRuntime
    from recovery_bootstrap_entry_v4 import stable
    from repeated_recovery_entry_v3 import slot_reader
    from root_node_controls_v2 import HostPins,LinuxOps,repin_telemetry
    from coherent_frozen_runtime_v2 import storage_identity
    ctx=staged_context(ticket) if locked_context is None else locked_context
    t,o,er,ir,pr,r,e,np,h,parent,vs,root,bp,bpin,j,ij=ctx;rv=verifier(root);a=BASE/('emergency-witness-'+ticket);name='emergency-witness-'+ticket
    with contextlib.ExitStack() as locks:
        if locked_context is None:locks.enter_context(j.lock());locks.enter_context(ij.lock())
        require(j.locked and ij.locked and quiet(h),'emergency-finish-ready-locks');sr=read(t/'start-approval.json');intent=decode(read(t/'start.intent'));at=intent['claimedAt'];start(sr,vs,pr,rv,o,er,ir,at);require(intent=={'approvalSha256':sha(sr),'preparedReceiptSha256':sha(pr),'claimedAt':at,'releaseAuthority':False},'emergency-finish-start-claim')
        fr=decode(read(t/'frozen.complete'));require(fr['phase']=='frozen' and fr['current']==r['current'] and fr['checkpoint']==r['checkpoint'] and fr['releaseAuthority'] is False and decode(read(t/'prior-ready.intent'))=={'phase':'prior-ready','identity':r['current'],'releaseAuthority':False},'emergency-finish-frozen-prefix')
        import re
        proof_log=exact(a/'fresh-release-proof.log',0,0o600,2*1024*1024);release_log=exact(a/'prior-release.log',0,0o600,2*1024*1024);require(re.search(rb'^FROZEN_WRITER_HEALTHY_NODE_CHILD_ABSENT [a-f0-9]{64}$',proof_log,re.M),'emergency-finish-fresh-proof')
        new=r['current'];old=e['priorIdentity'];x=h.context();require(x['identity']==new and x['stage'].name==r['stage'] and sha(read(x['stage']/'seal.json'))==r['sealSha256'] and decode(exact(ROOT/'node-release'/'release.json',0,0o444))=={'claimSha256':new['claimSha256'],'topologySha256':new['topologySha256'],'releaseAuthority':True},'emergency-finish-release-marker')
        oldhc=decode(read(BASE/'host-profile.json'));S=pathlib.Path('/opt/odisseu-site-telemetry-v1');oldhash=oldhc['initialExporterSha256'];newhash=r['newExporterSha256'];adapter=FixedRuntime.__new__(FixedRuntime);adapter.prior=old;adapter.current=new;adapter.cp=r['checkpoint']
        original_exporter_hash=h.exporter_hash
        def observed_exporter():
            hsh=sha(exact(S/'exporter.py',0,0o600,1024*1024));require(hsh in (oldhash,newhash),'emergency-finish-exporter-drift');return hsh
        h.exporter_hash=observed_exporter
        oldpins={**{k:old[k] for k in ('claimSha256','enrollmentSha256','topologySha256')},'node':e['nodeId'],'nodeImage':old['images']['node']};newpins={**{k:new[k] for k in ('claimSha256','enrollmentSha256','topologySha256')},'node':r['newNodeId'],'nodeImage':new['images']['node']}
        def target(q):
            require(q==newpins and quiet(h) and h.c.read_root_claim()==x['claim'] and storage_identity(h,x['top'])==e['storageContinuitySha256'],'emergency-finish-ready-continuity');l=h.live_light(x);h.source(x);return l['identity']==new and l['node']==newpins['node'] and l['writerOpen'] is True and l['ready'] is True
        deadline=time.monotonic()+60
        while not target(newpins):require(time.monotonic()<deadline,'emergency-whatsapp-not-ready');time.sleep(2)
        def save_phase(n,value):
            f=t/(n+'.complete');raw=canonical(value)
            if os.path.lexists(f):require(read(f)==raw,'emergency-finish-phase-conflict')
            else:exclusive(f,raw);sync(t)
            return value
        phases=[fr,save_phase('prior-ready',adapter.receipt('prior-ready',canonical({'sealedReleaseLogSha256':sha(release_log),'freshProofLogSha256':sha(proof_log),'actualReadyVerified':True,'releaseAuthority':False}),new,r['checkpoint']))]
        tp=t/'telemetry.intent';arc=a/'telemetry-repin';hp=HostPins(oldhc['hostSha256'],old['enrollmentSha256'],old['claimSha256'],old['topologySha256'],e['stage'],r['controllerSha256'],r['releaseProofSha256'],oldhash,oldhc['telemetrySchemaSha256']);ops=LinuxOps(hp,e['writerId'])
        expected_intent={'phase':'telemetry','identity':new,'releaseAuthority':False}
        if os.path.lexists(tp):require(decode(read(tp))==expected_intent,'emergency-finish-telemetry-intent')
        else:require(not os.path.lexists(arc) and observed_exporter()==oldhash,'emergency-finish-telemetry-before');exclusive(tp,canonical(expected_intent));sync(t)
        if not os.path.lexists(arc):
            require(observed_exporter()==oldhash,'emergency-finish-old-exporter');rep=repin_telemetry(S,arc,hp,oldpins,newpins,target,ops.status,ops.export_dry,ops.export_once,ops.start_timer)
        else:
            # Only completed telemetry transaction may be consumed. Partial
            # swaps stay preserved for read-only diagnosis, never replay.
            done=read(arc/'complete.json');row=decode(done);require(row=={'status':'SITE_TELEMETRY_REPIN_COMPLETE','new':newpins,'exporterSha256':newhash,'schemaSha256':hp.schema_sha,'timerActive':True} and observed_exporter()==newhash and ops.status(TIMER)=='active','emergency-finish-telemetry-complete');rep=sha(done)
        h.exporter_hash=original_exporter_hash;require(observed_exporter()==newhash and target(newpins),'emergency-finish-exporter');phases.append(save_phase('telemetry',adapter.receipt('telemetry',canonical({'repinReceiptSha256':rep,'releaseAuthority':False}),new,r['checkpoint'])))
        st,live=stable(h,{'current':new});b,policy=verify_enrollment(read(t/'new-baseline.json'),bp,bpin);require({k:sha(slot_reader(h,live)(k,policy)) for k in policy.slots}==b['baselineFileHashes'],'emergency-finish-unchanged-slot-bytes')
        body={**r,'protocol':READY,'kind':'root-emergency-supervisor-image-ready','preparedReceiptSha256':sha(pr),'startApprovalSha256':sha(sr),'startClaimedAt':at,'readyEvidenceSha256':sha(canonical(phases)),'physicalEvidenceSha256':st,'ready':True,'writerOpen':True,'sourceRetired':True,'telemetryReady':True};env=sign(body,READY,root.sign,rv);require(ready(env,rv,pr,o,vs,er,ir,sr)==body,'emergency-finish-ready-signed')
        for n in ('ready-receipt.json','root-receipt.json'):
            if os.path.lexists(t/n):require(read(t/n)==env,'emergency-finish-ready-conflict')
            else:exclusive(t/n,env)
        sync(t);row={'envelope':env.decode(),'envelopeSha256':sha(env),'releaseAuthority':False}
        if os.path.lexists(j.path/(name+'-ready.json')):require(j._checked(name+'-ready.json')==row,'emergency-finish-ready-journal-conflict')
        else:j._write(name+'-ready.json',row,True)
        return {'readyReceiptEnvelope':env.decode(),'releaseAuthority':False}

def activate_epoch(ticket,ack_raw):
    from emergency_executor_provenance_v1 import verify as verify_executor
    import pwd
    from entry_v2 import CONFIG,OUT
    from recovery_bootstrap_installer_v4 import OUT as IO
    from emergency_frozen_activation_v1 import activate
    from emergency_frozen_transition_v1 import ready
    from recovery_bootstrap_entry_v4 import stable
    from repeated_recovery_entry_v3 import slot_reader
    t,o,er,ir,pr,r,e,np,h,parent,vs,root,bp,bpin,j,ij=staged_context(ticket);rv=verifier(root);sr=read(t/'start-approval.json');rr=read(t/'root-receipt.json');result=ready(rr,rv,pr,o,vs,er,ir,sr)
    req={k:decode(decode(o)['payload'].encode())[k] for k in REQ};q=sha(canonical(req));d=folder(q);old=decode(read(BASE/'profile.json'));im=read(IC/'manifest.json',0o444)
    phases=[decode(read(t/(n+'.complete'))) for n in ('frozen','prior-ready','telemetry')];require(sha(canonical(phases))==result['readyEvidenceSha256'],'emergency-activation-phases')
    def current_ready():return stable(h,{'current':result['current']})[0]
    def verified_staged(r,s):
        tr,nn,nm,ni,imn,wf=source_bundle(h,result['reviewedExecutorSourceSha'],s['old-manifest.json'],im);ez=read(d/'executor.zip',limit=16*1024*1024)
        require(tr==result['reviewedBuilderTreeSha'] and nm==s['new-manifest.json'] and sha(imn)==result['newIndependentCodeManifestSha256'] and sha(ez)==result['reviewedExecutorArtifactSha256'] and verify_executor(ez,h.github(),result['reviewedExecutorSourceSha'],tr,nn,ni) is True and sha(wf)==np['workflowSha256'],'emergency-activation-source')
        st,live=stable(h,{'current':result['current']});b,policy=verify_enrollment(s['new-baseline.json'],bp,bpin);require(st==result['physicalEvidenceSha256'] and {k:sha(slot_reader(h,live)(k,policy)) for k in policy.slots}==b['baselineFileHashes'],'emergency-activation-live-slot-pins');return True
    def verify_new(s,r,archive):
        nxt=module_from(BASE/'admitted_host_v2.py',np['evidenceSha256'],'emergency_activated_host').Host(BASE,np,decode(s['new-host-profile.json']));return stable(nxt,{'current':result['current']})[0]
    env=activate(t,j,ij,base=BASE,code=CODE,config=CONFIG,new_code=normal_folder(q),inbox=IN,outbox=OUT,transport_uid=pwd.getpwnam('odisseu-release-v2-transport').pw_uid,ibase=IB,icode=IC,iconfig=IP,new_icode=independent_folder(q),ii=II,io=IO,independent_uid=pwd.getpwnam('odisseu-recovery-v1-transport').pw_uid,ack_raw=ack_raw,verify_site=vs,verify_root=rv,sign_root=root.sign,verify_current=current_ready,verify_staged=verified_staged,verify_new=verify_new,quiet=lambda:quiet(h),key_digest=lambda:keys_digest(old,root,bpin),clock=clock)
    return {'completionEnvelope':env.decode(),'releaseAuthority':False}

def resume_timers(ticket,raw):
    import re
    from emergency_frozen_transition_v1 import ready,completion,resume
    from recovery_bootstrap_entry_v4 import stable
    from prior_restore_host_v2 import TIMERS,SERVICES
    from recovery_bootstrap_installer_v4 import UNIT_NAMES,UNITS
    from systemd_executor_guard_v1 import static_unit
    from independent_epoch_journal_v1 import open_epoch
    t=stagefolder(ticket);pr=read(t/'prepared-receipt.json');o=read(t/'owner-approval.json');er=read(t/'frozen-evidence.json');ir=read(t/'image-proof.json');sr=read(t/'start-approval.json');rr=read(t/'root-receipt.json');ack=read(t/'site-activation-ack.json');cr=read(t/'activation.complete')
    profile_raw,p,m,h,hc,parent,vs,root,bp,bpin=current();rv=verifier(root);r=ready(rr,rv,pr,o,vs,er,ir,sr);c=completion(cr,rv,ack,vs,rr,r)
    e=decode(read(IB/'enrollment.json'));it=decode(read(IP/'transport-profile.json',0o444));vi=pinned_ed25519_verifier(e['siteSPKI'],e['sitePin']);existing=os.path.lexists(t/'resume.intent');at0=decode(read(t/'resume.intent'))['claimedAt'] if existing else clock();permission=resume(raw,vi,cr,c,at0)
    require(permission['ticket']==ticket and sha(profile_raw)==c['newProfileSha256']==parent['profileSha256']==e['profileSha256']==it['profileSha256'] and parent['rootReceiptSha256']==sha(rr)==e['parentRootReceiptSha256'] and parent['activationCompleteSha256']==sha(cr) and sha(m)==c['newNormalCodeManifestSha256']==e['normalCodeManifestSha256'] and c['newIndependentCodeManifestSha256']==e['codeManifestSha256']==it['codeManifestSha256'] and keys_digest(p,root,bpin)==c['unchangedKeysSha256'],'emergency-resume-exact-epoch')
    verify_bundle(IC,c['newIndependentCodeManifestSha256']);open_epoch(IB,sha(profile_raw),sha(rr),e['codeManifestSha256'],previous=c['oldProfileSha256'],activation=sha(cr));stable(h,parent)
    if existing:
        require(read(t/'site-resume.json')==raw and decode(read(t/'resume.intent'))=={'permissionSha256':sha(raw),'claimedAt':at0,'releaseAuthority':False},'emergency-resume-existing-claim')
        timers=(*TIMERS,*[n for n in UNIT_NAMES if n.endswith('.timer')])
        for n in timers:
            row=static_unit(n,UNITS/n,runner=h.call);require(row['DropInPaths']=='' and row['FragmentPath']==str(UNITS/n) and row['Unit']==n.removesuffix('.timer')+'.service' and row['ActiveState']=='active','emergency-resume-existing-timer-not-active')
        for n in (*SERVICES,*[v for v in UNIT_NAMES if v.endswith('.service')]):
            row=static_unit(n,UNITS/n,runner=h.call);role='root' if '-root.service' in n else 'transport';independent=n.startswith('odisseu-independent-');exe='/opt/odisseu-independent-recovery-code-v1/independent_recovery_entry_v1.py' if independent else '/opt/odisseu-contabo-release-code-v2/entry_v2.py';user='root' if role=='root' else 'odisseu-recovery-v1-transport' if independent else 'odisseu-release-v2-transport'
            require(row['DropInPaths']=='' and row['FragmentPath']==str(UNITS/n) and row['ExecStartPre']==row['ExecStartPost']=='' and row['ExecStart'].count('argv[]=')==1 and re.search(r'argv\[\]=/usr/bin/python3 -I -B '+re.escape(exe)+' '+role+r' ;',row['ExecStart']) and (row['User']==user or role=='root' and not independent and row['User']==''),'emergency-resume-existing-service')
        stable(h,parent);done={'permissionSha256':sha(raw),'timers':list(timers),'releaseAuthority':False}
        if os.path.lexists(t/'resume.complete'):require(decode(read(t/'resume.complete'))==done,'emergency-resume-existing-complete')
        else:exclusive(t/'resume.complete',canonical(done));sync(t)
        return True
    require(quiet(h),'emergency-resume-quiet')
    for n in (*TIMERS,*SERVICES,*UNIT_NAMES):
        row=static_unit(n,UNITS/n,runner=h.call);require(row['DropInPaths']=='' and row['FragmentPath']==str(UNITS/n) and row['ActiveState'] in ('inactive','failed'),'emergency-resume-static-unit')
        if n.endswith('.timer'):require(row['Unit']==n.removesuffix('.timer')+'.service' and row['ActiveState']=='inactive','emergency-resume-target')
        else:
            role='root' if '-root.service' in n else 'transport';independent=n.startswith('odisseu-independent-');exe='/opt/odisseu-independent-recovery-code-v1/independent_recovery_entry_v1.py' if independent else '/opt/odisseu-contabo-release-code-v2/entry_v2.py';user='root' if role=='root' else 'odisseu-recovery-v1-transport' if independent else 'odisseu-release-v2-transport';require(row['ExecStartPre']==row['ExecStartPost']=='' and row['MainPID']=='0' and row['ExecStart'].count('argv[]=')==1 and re.search(r'argv\[\]=/usr/bin/python3 -I -B '+re.escape(exe)+' '+role+r' ;',row['ExecStart']) and (row['User']==user or role=='root' and not independent and row['User']==''),'emergency-resume-execstart')
    require(not any(os.path.lexists(t/n) for n in ('site-resume.json','resume.intent','resume.complete')),'emergency-resume-attempt');at=clock();require(resume(raw,vi,cr,c,at)==permission,'emergency-resume-window');exclusive(t/'site-resume.json',raw);exclusive(t/'resume.intent',canonical({'permissionSha256':sha(raw),'claimedAt':at,'releaseAuthority':False}));sync(t)
    require(clock()<permission['expiresAt'],'emergency-resume-expired-before-start');timers=(*TIMERS,*[n for n in UNIT_NAMES if n.endswith('.timer')]);subprocess.run(['/usr/bin/systemctl','start',*timers],check=True,timeout=30,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    require(all(h.call(['/usr/bin/systemctl','is-active',n]).strip()==b'active' for n in timers),'emergency-resume-timers');stable(h,parent);exclusive(t/'resume.complete',canonical({'permissionSha256':sha(raw),'timers':list(timers),'releaseAuthority':False}));sync(t);return True

def emit(ticket,phase):
    from emergency_frozen_transition_v1 import PREPARED,READY,COMPLETE
    from prior_restore_reconciliation_v2 import signed
    from machine_v2 import envelope
    t=stagefolder(ticket);root=key('root-signing.der');rv=verifier(root);require(phase in ('prepared','ready','complete'),'emergency-relay-phase')
    if phase=='prepared':
        raw=read(t/'prepared-receipt.json');body=signed(raw,PREPARED,rv);require(body['ticket']==ticket and sha(read(t/'new-baseline.json'))==body['newBaselineSha256'] and sha(read(t/'frozen-evidence.json'))==body['frozenEvidenceSha256'] and sha(read(t/'image-proof.json'))==body['imageReceiptSha256'],'emergency-relay-prepared');data={'kind':'root-emergency-witness-image-v1-prepared','preparedReceiptEnvelope':raw.decode(),'newBaselineEnvelope':read(t/'new-baseline.json').decode(),'frozenEvidenceEnvelope':read(t/'frozen-evidence.json').decode(),'imageProofEnvelope':read(t/'image-proof.json').decode()}
    elif phase=='ready':
        raw=read(t/'root-receipt.json');body=signed(raw,READY,rv);require(body['ticket']==ticket and sha(read(t/'prepared-receipt.json'))==body['preparedReceiptSha256'] and sha(read(t/'start-approval.json'))==body['startApprovalSha256'],'emergency-relay-ready');data={'kind':'root-emergency-witness-image-v1-ready','readyReceiptEnvelope':raw.decode()}
    else:
        raw=read(t/'activation.complete');body=signed(raw,COMPLETE,rv);require(body['ticket']==ticket and body['releaseAuthority'] is False,'emergency-relay-complete');data={'kind':'root-emergency-witness-image-v1-complete','completionEnvelope':raw.decode()}
    return envelope('release/emergency-witness-image-v1-'+phase,data,root,clock())

def diagnostic(ticket):
    """Bounded immutable phase inventory only; never execute or retry.
    Unknown partial image/promotion/activation states require independent
    reconciliation, not automatic repair. No raw envelope or secret bytes.
    """
    import stat,hashlib
    require(os.geteuid()==0 and matches(TICKET,ticket),'emergency-diagnostic-ticket');t=stagefolder(ticket);a=BASE/('emergency-witness-'+ticket)
    def file(path):
        if not os.path.lexists(path):return {'present':False}
        s=path.lstat()
        if stat.S_ISDIR(s.st_mode):return {'present':True,'type':'directory','uid':s.st_uid,'mode':oct(stat.S_IMODE(s.st_mode))}
        require(path.resolve()==path and stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and 0<s.st_size<=16*1024*1024,'emergency-diagnostic-file')
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(f.fileno());require(st.st_ino==s.st_ino and st.st_dev==s.st_dev and st.st_size==s.st_size,'emergency-diagnostic-race');raw=f.read(16*1024*1024+1)
        require(len(raw)==s.st_size,'emergency-diagnostic-size');return {'present':True,'type':'regular','size':s.st_size,'mode':oct(stat.S_IMODE(s.st_mode)),'sha256':sha(raw)}
    phase_names=('owner-approval.json','frozen-evidence.json','image-proof.json','prepared-receipt.json','start.intent','start-approval.json','frozen.intent','frozen.complete','prior-ready.intent','prior-ready.complete','telemetry.intent','telemetry.complete','ready-receipt.json','root-receipt.json','activation.intent','activation.complete','old-epoch','old-independent','site-resume.json','resume.intent','resume.complete')
    arc_names=('old-stage-revocation.intent','native-checkpoint.intent','native-checkpoint.json','emergency-plan.json','image-build/intent.json','image-build/verified.json','staged/node-create-intent.json','staged/node-staged.json','promotion/intent.json','promotion/stage-code.done','promotion/retire-old-node.intent','promotion/retire-old-node.done','promotion/archive-markers.done','promotion/rotate-claim.done','promotion/publish-frozen-pins.done','promotion/completed-no-release.json','start-frozen.log','fresh-release-proof.log','prior-release.log','telemetry-repin/intent.json','telemetry-repin/complete.json')
    return {'ticket':ticket,'stage':{n:file(t/n) for n in phase_names},'physical':{n:file(a/n) for n in arc_names},'currentProfile':file(BASE/'profile.json'),'normalManifest':file(CODE/'manifest.json'),'independentManifest':file(IC/'manifest.json'),'currentHostProfile':file(BASE/'host-profile.json'),'currentTopology':file(ROOT/'topology.json'),'currentEnrollment':file(CUT/'enrollment.json'),'currentRelease':file(ROOT/'node-release'/'release.json'),'currentReleaseAttempt':file(CUT/'release-attempt.json'),'currentWitnessPresent':os.path.lexists(ROOT/'witness-public'/'frame.edn'),'releaseAuthority':False}
