"""Fixed root-only continuation of the exact already-built emergency image.
Initial owner claim is immutable; all NEW physical authority comes from distinct
fresh Site signature. No image build/save, timer restart, or candidate release.
"""
import os,pathlib,time,stat,hashlib,copy
from plan_contract import canonical,decode,require,sha,matches,HEX64,HEX40,TICKET
from emergency_frozen_entry_v1 import (BASE,ROOT,CUT,CODE,IC,folder,stagefolder,normal_folder,independent_folder,old_context,empty,read,quiet,clock,verifier,source_bundle,finish_prepared)
from emergency_frozen_authority_v1 import approval,observe,PHASE
from emergency_frozen_transition_v1 import IMAGE_DOMAIN,image,sign,prepared
from emergency_witness_image_v1 import BASE_IMAGE,BASE_SOURCE,FIXED_SOURCE,NEW,OLD,validate_result,BASE_TAG
from emergency_oci_archive_v1 import inspect_oci_saved_image
from emergency_oci_continuation_contract_v1 import EVIDENCE,COMPLETE,evidence,owner,completion,ContinuationPromotion
from emergency_oci_continuation_provenance_v1 import verify as provenance
from candidate_builder import exclusive,sync
from prior_restore_activation_v2 import exact,manifest
from recovery_bootstrap_installer_v4 import verify_bundle
from coherent_frozen_runtime_v2 import storage_identity
from root_node_controls_v2 import roles
from node_readmit_staged_v2 import stage_node,stopped,SECCOMP
from claim_promotion_v2 import promote,Paths,PhysicalInventoryVerifier
from stage_code_v2 import render
from admitted_host_v2 import module_from,code_bytes
from lifecycle_v2 import covers

def attempt(q,ticket):
 require(matches(HEX64,q) and matches(TICKET,ticket),'emergency-continuation-pins');return BASE/('emergency-witness-'+ticket),BASE/('emergency-oci-continuation-'+ticket),folder(q),stagefolder(ticket)

def archive_digest(p):
 s=p.lstat();require(p.resolve()==p and stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=5*1024**3,'emergency-continuation-archive-file');fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 with os.fdopen(fd,'rb') as f:
  st=os.fstat(f.fileno());require((st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns)==(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns),'emergency-continuation-archive-open');h=hashlib.sha256();n=0
  while True:
   b=f.read(1024*1024)
   if not b:break
   h.update(b);n+=len(b)
 s1=p.lstat();require(n==s.st_size and (s1.st_dev,s1.st_ino,s1.st_size,s1.st_mtime_ns)==(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns),'emergency-continuation-archive-race');return h.hexdigest()

def original(q,ticket,ctx):
 a,d,rd,t=attempt(q,ticket);raw,p,m,h,hc,parent,vs,root,bp,bpin,im,j,ij=ctx;rv=verifier(root);name='emergency-witness-'+ticket
 require(j.locked and ij.locked and quiet(h) and not os.path.lexists(t),'emergency-continuation-frozen-idle');empty(j,ij,(name+'-intent.json',));require(h.journal() is None,'emergency-continuation-no-normal-operation')
 reqraw=read(rd/'request.json');req=decode(reqraw);er=read(rd/'frozen-evidence.json');initial=read(rd/'owner-approval-input.json');intent=j._checked(name+'-intent.json');at=intent['claimedAt'];o,e=approval(initial,vs,er,rv,at)
 require(sha(reqraw)==q and o['ticket']==ticket and {k:v for k,v in o.items() if k not in ('action','ticket','approvedAt','expiresAt')}==req and intent=={'approvalSha256':sha(initial),'claimedAt':at,'frozenEvidenceSha256':sha(er),'releaseAuthority':False} and clock()>=o['expiresAt'],'emergency-continuation-original-claim')
 require({x.name for x in a.iterdir()}=={'owner-approval.json','frozen-evidence.json','image-build'} and read(a/'owner-approval.json')==initial and read(a/'frozen-evidence.json')==er,'emergency-continuation-no-physical-mutation')
 b=a/'image-build';bi=read(b/'intent.json');require(decode(bi)=={'oldImage':BASE_IMAGE,'sourceSha':FIXED_SOURCE,'artifactSha256':o['artifactSha256'],'releaseAuthority':False} and {x.name for x in b.iterdir()}=={'context','intent.json','build.log','image.tar'} and {x.name for x in (b/'context').iterdir()}=={'Dockerfile','supervisor.cjs'},'emergency-continuation-completed-build-only')
 def idle():empty(j,ij,(name+'-intent.json',));return quiet(h)
 fresh,x=observe(h,parent,sha(raw),sha(m),sha(im),e['checkpointFloor'],idle,j,ij,clock);require({k:v for k,v in fresh.items() if k!='observedAt'}=={k:v for k,v in e.items() if k!='observedAt'},'emergency-continuation-original-frozen-drift')
 return a,d,rd,t,initial,er,o,e,intent,bi,fresh,x

def current_image(a,h):
 old=h.docker.inspect('image',BASE_IMAGE);tag=h.docker.inspect('image',BASE_TAG);child=h.docker.inspect('image','odisseu-node-runtime:sealed-emergency-'+FIXED_SOURCE);new=exact(a/'image-build'/'context'/'supervisor.cjs',0,0o444,32768)
 require(old['Id']==tag['Id']==BASE_IMAGE and sha(new)==NEW and old['Config']==child['Config'] and old['RootFS']['Layers']==child['RootFS']['Layers'][:-1],'emergency-continuation-existing-image');return old,child,new

def review(q,ticket,source,tree,artifact,source_dir):
 ctx=old_context();raw,p,m,h,hc,parent,vs,root,bp,bpin,im,j,ij=ctx;rv=verifier(root)
 with j.lock(),ij.lock():
  a,d,rd,t,initial,er,o,e,intent,bi,fresh,x=original(q,ticket,ctx);require(not os.path.lexists(d),'emergency-continuation-review-exists')
  verifier_sha=provenance(artifact,h.github(),source,tree,source_dir);old,child,new=current_image(a,h)
  b=a/'image-build';archive=b/'image.tar';digest=archive_digest(archive);old_bytes,last,meta=inspect_oci_saved_image(archive,old,child,new);require(sha(old_bytes)==OLD and archive_digest(archive)==digest,'emergency-continuation-image-archive')
  # No claim that the lost in-memory build timestamps were retained. Bound
  # containing-directory mtime by the preceding exclusive build intent and
  # sealed local build log completion, both preserved root-owned files.
  log=b/'build.log';lograw=exact(log,0,0o600,4*1024*1024);require(bool(lograw),'emergency-continuation-build-log');lo=int((b/'intent.json').lstat().st_mtime);hi=int(log.lstat().st_mtime);require(intent['claimedAt']<=lo<=hi<=int(archive.lstat().st_mtime),'emergency-continuation-build-time-evidence')
  result=validate_result(old,child,last,new,meta,(lo,hi));ir=sign({**result,'protocol':IMAGE_DOMAIN,'kind':'root-emergency-supervisor-only-image-verified','ticket':ticket,'ownerApprovalSha256':sha(initial),'frozenEvidenceSha256':sha(er),'artifactSha256':o['artifactSha256']},IMAGE_DOMAIN,root.sign,rv);image(ir,rv,initial,o)
  # Re-observe after expensive archive verification. Old physical identity and
  # proof stay exactly unchanged, and no initial operation may have advanced.
  a,d,rd,t,initial,er,o,e,intent,bi,fresh,x=original(q,ticket,ctx)
  body={'protocol':EVIDENCE,'kind':'root-claimed-supervisor-promotion-continuation-no-release','ticket':ticket,'reviewSha256':q,'originalApprovalSha256':sha(initial),'originalClaimedAt':intent['claimedAt'],'originalJournalIntentSha256':sha(canonical(intent)),'imageBuildIntentSha256':sha(bi),'imageArchiveSha256':digest,'verifiedImageReceiptSha256':sha(ir),'oldProfileSha256':sha(raw),'priorIdentity':e['priorIdentity'],'parentRootReceiptSha256':o['parentRootReceiptSha256'],'parentActivationCompleteSha256':o['parentActivationCompleteSha256'],'frozenEvidenceSha256':sha(er),'reviewedVerifierSha256':verifier_sha,'reviewedVerifierSourceSha':source,'reviewedVerifierTreeSha':tree,'reviewedVerifierArtifactSha256':sha(artifact),'newNodeImage':child['Id'],'observedAt':clock(),'releaseAuthority':False};ev=sign(body,EVIDENCE,root.sign,rv);require(evidence(ev,rv,initial,vs,er,ir,clock())==body,'emergency-continuation-signed-evidence')
  d.mkdir(mode=0o700);sync(BASE)
  for n,v in {'evidence.json':ev,'image-proof.json':ir,'supplement.zip':artifact,'build-verification.json':canonical({'archiveSha256':digest,'buildIntentSha256':sha(bi),'buildLogSha256':sha(lograw),'imageProofSha256':sha(ir),'observedBuildWindow':[lo,hi],'releaseAuthority':False})}.items():exclusive(d/n,v)
  sync(d);return {'continuationEvidenceEnvelope':ev.decode(),'imageProofEnvelope':ir.decode(),'releaseAuthority':False}

def continue_promotion(q,ticket,permission,source_dir):
    ctx=old_context();raw,p,m,h,hc,parent,vs,root,bp,bpin,im,j,ij=ctx;rv=verifier(root);name='emergency-witness-'+ticket
    with j.lock(),ij.lock():
        a,d,rd,t,owner_raw,er,o,e,intent,bi,fresh,x=original(q,ticket,ctx);evraw=read(d/'evidence.json');iraw=read(d/'image-proof.json');permission_body,ev=owner(permission,vs,evraw,rv,owner_raw,er,iraw,clock())
        require(ev['ticket']==ticket and ev['reviewSha256']==q and ev['imageBuildIntentSha256']==sha(bi) and ev['originalJournalIntentSha256']==sha(canonical(intent)) and not any(os.path.lexists(d/n) for n in ('owner-permission.json','continuation.intent','completion.json')),'emergency-continuation-no-replay')
        artifact=read(d/'supplement.zip',limit=1024*1024);require(sha(artifact)==ev['reviewedVerifierArtifactSha256'] and provenance(artifact,h.github(),ev['reviewedVerifierSourceSha'],ev['reviewedVerifierTreeSha'],source_dir)==ev['reviewedVerifierSha256'],'emergency-continuation-reviewed-supplement')
        old,child,new=current_image(a,h);require(child['Id']==ev['newNodeImage'] and archive_digest(a/'image-build'/'image.tar')==ev['imageArchiveSha256'],'emergency-continuation-image-readback')
        v=decode(read(d/'build-verification.json'));require(v['archiveSha256']==ev['imageArchiveSha256'] and v['buildIntentSha256']==sha(bi) and v['imageProofSha256']==sha(iraw) and sha(exact(a/'image-build'/'build.log',0,0o600,4*1024*1024))==v['buildLogSha256'],'emergency-continuation-build-proof-readback')
        # Verify exact originally staged c527 executor files (not replaced by
        # supplemental owner-only files) and public baseline before claim.
        nm=exact(normal_folder(q)/'manifest.json',0,0o444);imn=exact(independent_folder(q)/'manifest.json',0,0o444);require(sha(nm)==o['newNormalCodeManifestSha256'] and sha(imn)==o['newIndependentCodeManifestSha256'] and manifest(nm,normal_folder(q),0) and verify_bundle(independent_folder(q),sha(imn)) and sha(read(BASE/'public-baseline.json'))==o['oldBaselineSha256'],'emergency-continuation-original-reviewed-bundles')
        a,d,rd,t,owner_raw,er,o,e,intent,bi,fresh,x=original(q,ticket,ctx);at=clock();require(owner(permission,vs,evraw,rv,owner_raw,er,iraw,at)==(permission_body,ev),'emergency-continuation-claim-window')
        continuation_intent=canonical({'ticket':ticket,'originalClaimedAt':intent['claimedAt'],'continuationClaimedAt':at,'continuationEvidenceSha256':sha(evraw),'continuationApprovalSha256':sha(permission),'releaseAuthority':False});exclusive(d/'owner-permission.json',permission);exclusive(d/'continuation.intent',continuation_intent);sync(d)
        def fresh_permission():
            require(permission_body['approvedAt']<=clock()<permission_body['expiresAt'] and j.locked and ij.locked and read(d/'owner-permission.json')==permission and read(d/'continuation.intent')==continuation_intent,'emergency-continuation-live-authority');return True
        fresh_permission();exclusive(a/'image-proof.json',iraw);exclusive(a/'image-build'/'verified.json',canonical({k:v for k,v in image(iraw,rv,owner_raw,o).items() if k not in ('protocol','kind','ticket','ownerApprovalSha256','frozenEvidenceSha256','artifactSha256')}));sync(a/'image-build');sync(a)
        app=roles(x['top']);storage=e['storageContinuitySha256']
        def physical():
            require(fresh_permission() and quiet(h) and h.c.read_root_claim()==x['claim'] and storage_identity(h,x['top'])==storage and h.verify_frozen(x)==app and not os.path.lexists(x['stage']/'REVOKED'),'emergency-continuation-frozen');require(h.source(x)==x['source'],'emergency-continuation-source-drift');return True
        # Exact authorized old stage revocation after actual physical fence;
        # never invent an earlier normal drain or terminal receipt.
        physical();fresh_permission();exclusive(a/'old-stage-revocation.intent',canonical({'stage':x['stage'].name,'frozenEvidenceSha256':sha(er),'releaseAuthority':False}));exclusive(x['stage']/'REVOKED',b'authorized root lifecycle maintenance\n');sync(x['stage']);sync(a)
        h.staged_top=lambda _:None
        def native():
            fresh_permission()
            # Observer is exact prior stopped holder. Even a warmup failure
            # before Host.scan's own finally must stop just that observer.
            reader=x['top']['roles']['native-reader'];cid=reader['id'];require(stopped(h.docker.inspect('container',cid)),'emergency-native-reader-precondition')
            try:
                value=h.scan(x);fresh_permission();return value
            finally:
                rr=h.docker.inspect('container',cid);require(rr['Id']==cid and rr['Image']==reader['image_id'],'emergency-native-reader-postcondition')
                if rr['State']['Running']:h.h._stop_exact(x['top'],'native-reader')
        fresh_permission();cached=h.cached_checkpoint;h.cached_checkpoint=lambda *args,**kwargs:None
        exclusive(a/'native-checkpoint.intent',canonical({'priorIdentity':x['identity'],'checkpointFloor':e['checkpointFloor'],'releaseAuthority':False}));fresh=native();h.cached_checkpoint=cached;cp=fresh['checkpoint'];require(covers(cp,e['checkpointFloor']) and storage_identity(h,x['top'])==storage,'emergency-native-checkpoint');exclusive(a/'native-checkpoint.json',canonical({'checkpoint':cp,'receiptSha256':fresh['receiptSha256'],'releaseAuthority':False}))
        cap=ContinuationPromotion(owner_raw,vs,er,rv,iraw,cp,evraw,permission,clock);plan=cap.plan;exclusive(a/'emergency-plan.json',canonical(plan));sync(a)
        staged=a/'staged';staged.mkdir(mode=0o700)
        def journal_guard(pl,phase):return j.locked and ij.locked and phase==PHASE and cap.check(pl) and j._checked(name+'-intent.json')['approvalSha256']==sha(owner_raw) and fresh_permission() and quiet(h)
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
        result=finish_prepared(q,ctx,locked=True);pr=result['preparedReceiptEnvelope'].encode();prepared(pr,rv,owner_raw,vs,er,iraw)
        done=read(a/'promotion'/'completed-no-release.json');body={'protocol':COMPLETE,'kind':'root-claimed-supervisor-promotion-continued-no-release','ticket':ticket,'originalApprovalSha256':sha(owner_raw),'continuationEvidenceSha256':sha(evraw),'continuationApprovalSha256':sha(permission),'originalClaimedAt':intent['claimedAt'],'continuationClaimedAt':at,'continuationIntentSha256':sha(continuation_intent),'promotionReceiptSha256':sha(done),'verifiedImageReceiptSha256':sha(iraw),'preparedReceiptSha256':sha(pr),'releaseAuthority':False};cr=sign(body,COMPLETE,root.sign,rv);completion(cr,rv,permission,vs,evraw,owner_raw,er,iraw,pr);exclusive(d/'completion.json',cr);sync(d);return cr


def finish_completed(q,ticket):
    """Only after completed durable physical promotion; never re-run it."""
    ctx=old_context();raw,p,m,h,hc,parent,vs,root,bp,bpin,im,j,ij=ctx;rv=verifier(root);a,d,rd,t=attempt(q,ticket)
    with j.lock(),ij.lock():
        require(quiet(h),'emergency-continuation-finish-idle');initial=read(a/'owner-approval.json');er=read(a/'frozen-evidence.json');ir=read(a/'image-proof.json');evraw=read(d/'evidence.json');permission=read(d/'owner-permission.json');intent_raw=read(d/'continuation.intent');it=decode(intent_raw);at=it['continuationClaimedAt'];o,e=owner(permission,vs,evraw,rv,initial,er,ir,at)
        require(it=={'ticket':ticket,'originalClaimedAt':e['originalClaimedAt'],'continuationClaimedAt':at,'continuationEvidenceSha256':sha(evraw),'continuationApprovalSha256':sha(permission),'releaseAuthority':False} and e['reviewSha256']==q and e['ticket']==ticket,'emergency-continuation-finish-intent')
        done=read(a/'promotion'/'completed-no-release.json');res=finish_prepared(q,ctx,locked=True);pr=res['preparedReceiptEnvelope'].encode();prepared(pr,rv,initial,vs,er,ir)
        body={'protocol':COMPLETE,'kind':'root-claimed-supervisor-promotion-continued-no-release','ticket':ticket,'originalApprovalSha256':sha(initial),'continuationEvidenceSha256':sha(evraw),'continuationApprovalSha256':sha(permission),'originalClaimedAt':e['originalClaimedAt'],'continuationClaimedAt':at,'continuationIntentSha256':sha(intent_raw),'promotionReceiptSha256':sha(done),'verifiedImageReceiptSha256':sha(ir),'preparedReceiptSha256':sha(pr),'releaseAuthority':False};cr=sign(body,COMPLETE,root.sign,rv);completion(cr,rv,permission,vs,evraw,initial,er,ir,pr)
        if os.path.lexists(d/'completion.json'):require(read(d/'completion.json')==cr,'emergency-continuation-finish-completion-conflict')
        else:exclusive(d/'completion.json',cr);sync(d)
        return cr

def relay_data(q,ticket):
    ctx=old_context();raw,p,m,h,hc,parent,vs,root,bp,bpin,im,j,ij=ctx;rv=verifier(root);a,d,rd,t=attempt(q,ticket)
    with j.lock(),ij.lock():
        require(quiet(h),'emergency-continuation-relay-idle');initial=read(a/'owner-approval.json');er=read(a/'frozen-evidence.json');ir=read(a/'image-proof.json');evraw=read(d/'evidence.json');permission=read(d/'owner-permission.json');cr=read(d/'completion.json');pr=read(t/'prepared-receipt.json');r=prepared(pr,rv,initial,vs,er,ir);c=completion(cr,rv,permission,vs,evraw,initial,er,ir,pr)
        require(r['ticket']==c['ticket']==ticket and r['profileSha256']==sha(raw) and sha(read(d/'continuation.intent'))==c['continuationIntentSha256'] and sha(read(a/'promotion'/'completed-no-release.json'))==c['promotionReceiptSha256'] and sha(read(t/'new-baseline.json'))==r['newBaselineSha256'] and h.c.read_root_claim()['sha256']==r['current']['claimSha256'],'emergency-continuation-relay-current')
        return {'kind':'root-emergency-witness-image-v1-prepared-continuation','preparedReceiptEnvelope':pr.decode(),'newBaselineEnvelope':read(t/'new-baseline.json').decode(),'frozenEvidenceEnvelope':er.decode(),'imageProofEnvelope':ir.decode(),'continuationReceiptEnvelope':cr.decode()},root
