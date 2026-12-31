"""Root-only inert review and exact remaining partial claim/pins amendment.
Historical original and first continuation receipts stay immutable.
"""
import os,pathlib,copy
from plan_contract import canonical,decode,require,sha,matches,HEX64,TICKET
from emergency_frozen_entry_v1 import BASE,ROOT,CUT,old_context,empty,quiet,clock,read,verifier,folder,stagefolder,finish_prepared,normal_folder,independent_folder
from emergency_frozen_authority_v1 import approval
from emergency_frozen_transition_v1 import image,prepared,sign
from emergency_oci_continuation_contract_v1 import owner as continuation_owner,completion as continuation_complete,COMPLETE as CONT_COMPLETE
from emergency_oci_continuation_entry_v1 import archive_digest
from emergency_promotion_amendment_contract_v1 import EVIDENCE,OWNER,COMPLETE,REMAINING,evidence,owner,completion,AmendmentCapability
from emergency_promotion_amendment_tail_v1 import verify_prefix,finish_tail
from candidate_builder import exclusive,sync
from claim_promotion_v2 import Paths,PhysicalInventoryVerifier,check_native
from node_readmit_staged_v2 import stopped
from prior_restore_activation_v2 import exact,manifest
from recovery_bootstrap_installer_v4 import verify_bundle
from coherent_frozen_runtime_v2 import storage_identity
from admitted_host_v2 import module_from
from lifecycle_v2 import covers

def paths(q,ticket):
 require(matches(HEX64,q) and matches(TICKET,ticket),'emergency-amendment-path-pins');return BASE/('emergency-witness-'+ticket),BASE/('emergency-oci-continuation-'+ticket),BASE/('emergency-promotion-amendment-'+ticket),folder(q),stagefolder(ticket)

def prior(q,ticket,ctx):
 a,c,d,rd,t=paths(q,ticket);raw,p,m,h,hc,parent,vs,root,bp,bpin,im,j,ij=ctx;rv=verifier(root);name='emergency-witness-'+ticket
 require(j.locked and ij.locked and quiet(h) and not os.path.lexists(t),'emergency-amendment-idle');empty(j,ij,(name+'-intent.json',));require(h.journal() is None,'emergency-amendment-no-normal-operation')
 require({v.name for v in c.iterdir()}=={'evidence.json','image-proof.json','supplement.zip','build-verification.json','owner-input.json','owner-permission.json','continuation.intent','post-native-continuation.intent'},'emergency-amendment-original-continuation-prefix')
 initial=read(a/'owner-approval.json');er=read(a/'frozen-evidence.json');ir=read(a/'image-proof.json');ce=read(c/'evidence.json');ca=read(c/'owner-permission.json');ci=read(c/'continuation.intent');pn=read(c/'post-native-continuation.intent');it=decode(ci);pnv=decode(pn);claim=j._checked(name+'-intent.json');original_at=claim['claimedAt'];continuation_at=it['continuationClaimedAt'];o,e=approval(initial,vs,er,rv,original_at);co,cev=continuation_owner(ca,vs,ce,rv,initial,er,ir,continuation_at);ip=image(ir,rv,initial,o)
 require(o['ticket']==ticket and cev['reviewSha256']==q and sha(read(rd/'request.json'))==q and read(rd/'owner-approval-input.json')==initial and read(rd/'frozen-evidence.json')==er and read(c/'owner-input.json')==ca and read(c/'image-proof.json')==ir and claim=={'approvalSha256':sha(initial),'claimedAt':original_at,'frozenEvidenceSha256':sha(er),'releaseAuthority':False} and it=={'ticket':ticket,'originalClaimedAt':original_at,'continuationClaimedAt':continuation_at,'continuationEvidenceSha256':sha(ce),'continuationApprovalSha256':sha(ca),'releaseAuthority':False} and clock()>=co['expiresAt'],'emergency-amendment-expired-claimed-prefix')
 planraw=read(a/'emergency-plan.json');plan=decode(planraw);native_raw=read(a/'native-checkpoint.json');native=decode(native_raw);cp=native['checkpoint'];from emergency_oci_continuation_contract_v1 import ContinuationPromotion
 original_cap=ContinuationPromotion(initial,vs,er,rv,ir,cp,ce,ca,lambda:continuation_at)
 require(plan==original_cap.plan and native['releaseAuthority'] is False and covers(cp,e['checkpointFloor']) and pnv=={'ticket':ticket,'continuationIntentSha256':sha(ci),'nativeReceiptSha256':sha(native_raw),'planSha256':sha(planraw),'claimedAt':pnv['claimedAt'],'releaseAuthority':False} and co['approvedAt']<=pnv['claimedAt']<co['expiresAt'],'emergency-amendment-original-plan-and-native')
 oldstage=CUT/e['stage'];stage=a/('release-'+sha(planraw));z=verify_prefix(plan,Paths.production(),a/'promotion',stage,a/'staged',oldstage,h.c)
 require(z['checkpoint']==cp and z['oldclaim']['sha256']==e['priorIdentity']['claimSha256'] and z['newtop']['roles']['node']['image_id']==ip['newImage'] and z['old']['node']==e['nodeId'] and sha(z['oldraw']['release'])==e['priorReleaseSha256'] and sha(z['oldraw']['attempt'])==e['priorReleaseAttemptSha256'] and sha(z['oldraw']['before'])==e['priorNodeMarkerSha256'] and sha(read(oldstage/'seal.json'))==e['sealSha256'],'emergency-amendment-exact-original-frozen')
 # The old published files have been archived; never call Host.context() to
 # guess a live claim. Reconstruct only from exact root-authenticated archive.
 olden=decode(z['oldraw']['enrollment']);oldr=decode(read(oldstage/'readmission.json'));seal=decode(read(oldstage/'seal.json'));ret=z['oldret'];oldclaim=z['oldclaim'];oldpins=h.c.witness_pins(oldclaim);steady=module_from(oldstage/'controller.py',oldr['controllerSha256'],'amendment_old_steady');proof=module_from(oldstage/'prove-release.py',oldr['releaseProofSha256'],'amendment_old_proof');steady.require_code();require(seal['claimSha256']==oldclaim['sha256'] and seal['retirementSha256']==sha(canonical(ret)) and steady.historical_closure(h.h,oldpins,ret)['status']=='SOURCE_FENCED_AND_IMPORT_PARITY_VERIFIED_NO_AUTHORITY','emergency-amendment-old-stage-seal')
 x={'enrollment':olden,'claim':oldclaim,'pins':oldpins,'top':z['oldtop'],'stage':oldstage,'receipt':oldr,'retirement':ret,'steady':steady,'proof':proof,'identity':h.identity(olden,z['oldtop'],oldstage,oldclaim)};x['source']=h.source(x);h.staged_top=lambda _:z['newtop'];h.context_cache=x
 require(x['identity']==e['priorIdentity'] and storage_identity(h,z['newtop'])==e['storageContinuitySha256'] and h.verify_frozen(x,allow_staged=True)==z['new'] and h.verify_frozen(x,allow_staged=True)==z['new'] and PhysicalInventoryVerifier(h.t,z['oldtop'],oldclaim)(z['newtop'],z['newclaim'],None) and h.c.read_root_claim()==oldclaim,'emergency-amendment-current-frozen-new-holder')
 newsteady=module_from(z['stage']/'controller.py',z['code']['stageHashes']['controller.py'],'amendment_new_steady');newsteady.require_code();require(newsteady.historical_closure(h.h,h.c.witness_pins(z['newclaim']),z['retirement'])['status']=='SOURCE_FENCED_AND_IMPORT_PARITY_VERIFIED_NO_AUTHORITY','emergency-amendment-new-stage-seal')
 history=h.cached_checkpoint(x,cp['basis'],native['receiptSha256'],exact=False);require(history is not None and history['checkpoint']==cp and history['receiptSha256']==native['receiptSha256'],'emergency-amendment-preserved-native-cache')
 nm=exact(normal_folder(q)/'manifest.json',0,0o444);imn=exact(independent_folder(q)/'manifest.json',0,0o444);require(sha(nm)==o['newNormalCodeManifestSha256'] and sha(imn)==o['newIndependentCodeManifestSha256'] and manifest(nm,normal_folder(q),0) and verify_bundle(independent_folder(q),sha(imn)) and sha(read(BASE/'public-baseline.json'))==o['oldBaselineSha256'],'emergency-amendment-original-executor-stage')
 return {'a':a,'c':c,'d':d,'rd':rd,'t':t,'initial':initial,'er':er,'ir':ir,'ce':ce,'ca':ca,'ci':ci,'pn':pn,'original_at':original_at,'continuation_at':continuation_at,'original':o,'oldEvidence':e,'plan':plan,'cp':cp,'native':native,'z':z,'x':x,'stage':stage,'oldstage':oldstage,'newsteady':newsteady}

def review(q,ticket,source,tree,artifact,source_dir):
 from emergency_promotion_amendment_provenance_v1 import verify
 ctx=old_context();raw,p,m,h,hc,parent,vs,root,bp,bpin,im,j,ij=ctx;rv=verifier(root)
 with j.lock(),ij.lock():
  s=prior(q,ticket,ctx);d=s['d'];require(not os.path.lexists(d),'emergency-amendment-review-exists');verifier_sha=verify(artifact,h.github(),source,tree,source_dir);s=prior(q,ticket,ctx);z=s['z'];e=s['oldEvidence'];ip=image(s['ir'],rv,s['initial'],s['original'])
  body={'protocol':EVIDENCE,'kind':'root-claimed-supervisor-promotion-amendment-no-release','ticket':ticket,'reviewSha256':q,'originalApprovalSha256':sha(s['initial']),'originalClaimedAt':s['original_at'],'continuationEvidenceSha256':sha(s['ce']),'continuationApprovalSha256':sha(s['ca']),'continuationClaimedAt':s['continuation_at'],'continuationIntentSha256':sha(s['ci']),'postNativeIntentSha256':sha(s['pn']),'planSha256':sha(canonical(s['plan'])),'promotionIntentSha256':z['intentSha256'],'completedPhaseInventorySha256':z['prefixSha256'],'oldProfileSha256':sha(raw),'priorIdentity':e['priorIdentity'],'parentRootReceiptSha256':parent['rootReceiptSha256'],'parentActivationCompleteSha256':parent['activationCompleteSha256'],'oldClaimSha256':z['oldclaim']['sha256'],'newClaimSha256':z['newclaim']['sha256'],'newTopologySha256':sha(canonical(z['newtop'])),'oldNodeId':z['old']['node'],'newNodeId':z['new']['node'],'newNodeImage':ip['newImage'],'verifiedImageReceiptSha256':sha(s['ir']),'remainingAction':REMAINING,'reviewedAmendmentSourceSha':source,'reviewedAmendmentTreeSha':tree,'reviewedAmendmentArtifactSha256':sha(artifact),'reviewedAmendmentSha256':verifier_sha,'observedAt':clock(),'releaseAuthority':False};ev=sign(body,EVIDENCE,root.sign,rv);require(evidence(ev,rv,s['initial'],vs,s['er'],s['ir'],s['ce'],s['ca'],clock())==body,'emergency-amendment-signed-evidence')
  d.mkdir(mode=0o700);sync(BASE);exclusive(d/'evidence.json',ev);exclusive(d/'amendment.zip',artifact);sync(d);return {'amendmentEvidenceEnvelope':ev.decode(),'releaseAuthority':False}

def finish(q,ticket,permission,source_dir):
 from emergency_promotion_amendment_provenance_v1 import verify
 ctx=old_context();raw,p,m,h,hc,parent,vs,root,bp,bpin,im,j,ij=ctx;rv=verifier(root)
 with j.lock(),ij.lock():
  s=prior(q,ticket,ctx);d=s['d'];evraw=read(d/'evidence.json');artifact=read(d/'amendment.zip',limit=1024*1024);perm,ev=owner(permission,vs,evraw,rv,s['initial'],s['er'],s['ir'],s['ce'],s['ca'],clock());require(ev['ticket']==ticket and ev['reviewSha256']==q and ev['completedPhaseInventorySha256']==s['z']['prefixSha256'] and ev['continuationIntentSha256']==sha(s['ci']) and ev['postNativeIntentSha256']==sha(s['pn']) and sha(artifact)==ev['reviewedAmendmentArtifactSha256'] and verify(artifact,h.github(),ev['reviewedAmendmentSourceSha'],ev['reviewedAmendmentTreeSha'],source_dir)==ev['reviewedAmendmentSha256'],'emergency-amendment-owner-observed-prefix')
  s=prior(q,ticket,ctx);z=s['z'];x=s['x'];cp=s['cp'];plan=s['plan'];require(z['prefixSha256']==ev['completedPhaseInventorySha256'] and z['intentSha256']==ev['promotionIntentSha256'] and not any(os.path.lexists(d/n) for n in ('owner-permission.json','amendment.intent','completion.json')),'emergency-amendment-no-replay');cap=AmendmentCapability(s['initial'],vs,s['er'],rv,s['ir'],cp,s['ce'],s['ca'],evraw,permission,clock);cap.start_window();at=clock();require(at+600<=perm['expiresAt'] and owner(permission,vs,evraw,rv,s['initial'],s['er'],s['ir'],s['ce'],s['ca'],at)==(perm,ev),'emergency-amendment-claim-window')
  intent=canonical({'ticket':ticket,'amendmentClaimedAt':at,'amendmentEvidenceSha256':sha(evraw),'amendmentApprovalSha256':sha(permission),'completedPhaseInventorySha256':z['prefixSha256'],'releaseAuthority':False});exclusive(d/'owner-permission.json',permission);exclusive(d/'amendment.intent',intent);sync(d)
  def guard():return cap.check(plan) and j.locked and ij.locked and quiet(h) and read(d/'owner-permission.json')==permission and read(d/'amendment.intent')==intent
  cached=h.cached_checkpoint
  def exact_cached(xx,b,receipt,*,exact=True):
   require(guard() and exact and b==cp['basis'],'emergency-amendment-exact-native-basis');v=cached(xx,b,receipt,exact=True);require(v is not None and v['checkpoint']==cp,'emergency-amendment-no-full-native-scan');return v
  h.cached_checkpoint=exact_cached;h.staged_top=lambda _:z['newtop']
  def native():
   require(guard(),'emergency-amendment-native-window');r=x['top']['roles']['native-reader'];cid=r['id'];require(stopped(h.docker.inspect('container',cid)),'emergency-amendment-native-stopped')
   try:v=h.scan(x);require(guard(),'emergency-amendment-native-window');return {k:v[k] for k in ('checkpoint','nativeIds','receiptSha256')}
   finally:
    v=h.docker.inspect('container',cid);require(v['Id']==cid and v['Image']==r['image_id'],'emergency-amendment-native-holder');
    if v['State']['Running']:h.h._stop_exact(x['top'],'native-reader')
  def observed():
   require(storage_identity(h,z['newtop'])==s['oldEvidence']['storageContinuitySha256'],'emergency-amendment-storage-continuity');return {'controllerInactive':h.service()['ActiveState']=='inactive','frameAbsent':not os.path.lexists(ROOT/'witness-public'/'frame.edn'),'writerFrozen':h.marker_frozen(),'nodeQuiescent':h.node_quiescent(),'holdersStopped':h.verify_frozen(x,allow_staged=True)}
  def historical(pins,ret):
   mod=x['steady'] if pins==x['pins'] else s['newsteady'];mod.require_code();return mod.historical_closure(h.h,pins,ret)['status']=='SOURCE_FENCED_AND_IMPORT_PARITY_VERIFIED_NO_AUTHORITY'
  finish_tail(plan,Paths.production(),s['a']/'promotion',s['stage'],s['a']/'staged',s['oldstage'],h.cfg['sourceExpected'],lambda:h.source(x),observed,native,h.c,h.docker,PhysicalInventoryVerifier(h.t,z['oldtop'],z['oldclaim']),guard,historical,cap)
  return finish_completed(q,ticket,ctx,locked=True)

def completed_inputs(q,ticket,ctx):
 raw,p,m,h,hc,parent,vs,root,bp,bpin,im,j,ij=ctx;rv=verifier(root);a,c,d,rd,t=paths(q,ticket);initial=read(a/'owner-approval.json');er=read(a/'frozen-evidence.json');ir=read(a/'image-proof.json');ce=read(c/'evidence.json');ca=read(c/'owner-permission.json');ci=read(c/'continuation.intent');pn=read(c/'post-native-continuation.intent');evraw=read(d/'evidence.json');permission=read(d/'owner-permission.json');ai=read(d/'amendment.intent');it=decode(ai);at=it['amendmentClaimedAt'];perm,ev=owner(permission,vs,evraw,rv,initial,er,ir,ce,ca,at);require(at+600<=perm['expiresAt'] and ev['ticket']==ticket and ev['reviewSha256']==q and ev['continuationIntentSha256']==sha(ci) and ev['postNativeIntentSha256']==sha(pn) and it=={'ticket':ticket,'amendmentClaimedAt':at,'amendmentEvidenceSha256':sha(evraw),'amendmentApprovalSha256':sha(permission),'completedPhaseInventorySha256':ev['completedPhaseInventorySha256'],'releaseAuthority':False},'emergency-amendment-completed-intent')
 done=read(a/'promotion'/'completed-no-release.json');v=decode(done);require(v['status']=='NODE_SUCCESSOR_READMITTED_NO_RELEASE' and v['newClaimSha256']==ev['newClaimSha256'] and v['newTopologySha256']==ev['newTopologySha256'] and v['releaseAuthority'] is False and h.c.read_root_claim()['sha256']==ev['newClaimSha256'],'emergency-amendment-completed-physical');return a,c,d,t,initial,er,ir,ce,ca,ci,evraw,permission,ai,ev,at,done,rv,vs,root

def finish_completed(q,ticket,ctx=None,*,locked=False):
 import contextlib
 if ctx is None:ctx=old_context()
 raw,p,m,h,hc,parent,vs,root,bp,bpin,im,j,ij=ctx
 with contextlib.ExitStack() as locks:
  if not locked:locks.enter_context(j.lock());locks.enter_context(ij.lock())
  require(j.locked and ij.locked and quiet(h),'emergency-amendment-finish-idle');a,c,d,t,initial,er,ir,ce,ca,ci,evraw,permission,ai,ev,at,done,rv,vs,root=completed_inputs(q,ticket,ctx)
  result=finish_prepared(q,ctx,locked=True);pr=result['preparedReceiptEnvelope'].encode();prepared(pr,rv,initial,vs,er,ir)
  cb={'protocol':CONT_COMPLETE,'kind':'root-claimed-supervisor-promotion-continued-no-release','ticket':ticket,'originalApprovalSha256':sha(initial),'continuationEvidenceSha256':sha(ce),'continuationApprovalSha256':sha(ca),'originalClaimedAt':ev['originalClaimedAt'],'continuationClaimedAt':ev['continuationClaimedAt'],'continuationIntentSha256':sha(ci),'promotionReceiptSha256':sha(done),'verifiedImageReceiptSha256':sha(ir),'preparedReceiptSha256':sha(pr),'releaseAuthority':False};cr=sign(cb,CONT_COMPLETE,root.sign,rv);continuation_complete(cr,rv,ca,vs,ce,initial,er,ir,pr)
  ab={'protocol':COMPLETE,'kind':'root-claimed-supervisor-promotion-amended-no-release','ticket':ticket,'originalApprovalSha256':sha(initial),'originalClaimedAt':ev['originalClaimedAt'],'continuationEvidenceSha256':sha(ce),'continuationApprovalSha256':sha(ca),'continuationClaimedAt':ev['continuationClaimedAt'],'amendmentEvidenceSha256':sha(evraw),'amendmentApprovalSha256':sha(permission),'amendmentClaimedAt':at,'amendmentIntentSha256':sha(ai),'promotionReceiptSha256':sha(done),'verifiedImageReceiptSha256':sha(ir),'preparedReceiptSha256':sha(pr),'releaseAuthority':False};ar=sign(ab,COMPLETE,root.sign,rv);completion(ar,rv,permission,vs,evraw,initial,er,ir,ce,ca,pr)
  for path,data in ((c/'completion.json',cr),(d/'completion.json',ar)):
   if os.path.lexists(path):require(read(path)==data,'emergency-amendment-completion-conflict')
   else:exclusive(path,data);sync(path.parent)
  return ar

def relay_data(q,ticket):
 ctx=old_context();raw,p,m,h,hc,parent,vs,root,bp,bpin,im,j,ij=ctx
 with j.lock(),ij.lock():
  require(quiet(h),'emergency-amendment-relay-idle');a,c,d,t,initial,er,ir,ce,ca,ci,evraw,permission,ai,ev,at,done,rv,vs,root=completed_inputs(q,ticket,ctx);pr=read(t/'prepared-receipt.json');cr=read(c/'completion.json');ar=read(d/'completion.json');r=prepared(pr,rv,initial,vs,er,ir);cc=continuation_complete(cr,rv,ca,vs,ce,initial,er,ir,pr);ac=completion(ar,rv,permission,vs,evraw,initial,er,ir,ce,ca,pr);require(r['ticket']==cc['ticket']==ac['ticket']==ticket and r['current']['claimSha256']==ev['newClaimSha256'] and r['current']['topologySha256']==ev['newTopologySha256'] and r['newNodeId']==ev['newNodeId'] and r['oldNodeId']==ev['oldNodeId'] and r['newNodeImage']==ev['newNodeImage'] and cc['promotionReceiptSha256']==ac['promotionReceiptSha256']==sha(done) and sha(read(t/'new-baseline.json'))==r['newBaselineSha256'],'emergency-amendment-relay-exact-prepared')
  return {'kind':'root-emergency-witness-image-v1-prepared-amendment','preparedReceiptEnvelope':pr.decode(),'newBaselineEnvelope':read(t/'new-baseline.json').decode(),'frozenEvidenceEnvelope':er.decode(),'imageProofEnvelope':ir.decode(),'continuationReceiptEnvelope':cr.decode(),'amendmentReceiptEnvelope':ar.decode()},root
