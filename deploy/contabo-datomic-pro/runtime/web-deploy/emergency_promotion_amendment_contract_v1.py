"""Separate fresh authority for the exact already partially promoted image.
No live operation in this module; original continuation remains historical.
"""
from plan_contract import canonical,fields,require,sha,matches,HEX64,HEX40,IMAGE,TICKET
from lifecycle_v2 import _identity
from prior_restore_reconciliation_v2 import signed
from coherent_frozen_transition_v2 import window
from emergency_oci_continuation_contract_v1 import owner as old_owner,ContinuationPromotion
from emergency_frozen_authority_v1 import PROTOCOL,approval as original_approval
EVIDENCE=PROTOCOL+'-promotion-amendment-evidence';OWNER=PROTOCOL+'-promotion-amendment';COMPLETE=PROTOCOL+'-promotion-amendment-complete'
REMAINING='rotate-claim-and-publish-frozen-pins'
PINS={'ticket','reviewSha256','originalApprovalSha256','originalClaimedAt','continuationEvidenceSha256','continuationApprovalSha256','continuationClaimedAt','continuationIntentSha256','postNativeIntentSha256','planSha256','promotionIntentSha256','completedPhaseInventorySha256','oldProfileSha256','priorIdentity','parentRootReceiptSha256','parentActivationCompleteSha256','oldClaimSha256','newClaimSha256','newTopologySha256','oldNodeId','newNodeId','newNodeImage','verifiedImageReceiptSha256','remainingAction','reviewedAmendmentSourceSha','reviewedAmendmentTreeSha','reviewedAmendmentArtifactSha256','reviewedAmendmentSha256','releaseAuthority'}
E_FIELDS=PINS|{'protocol','kind','observedAt'}
O_FIELDS=PINS|{'protocol','action','amendmentEvidenceSha256','approvedAt','expiresAt'}
C_FIELDS={'protocol','kind','ticket','originalApprovalSha256','originalClaimedAt','continuationEvidenceSha256','continuationApprovalSha256','continuationClaimedAt','amendmentEvidenceSha256','amendmentApprovalSha256','amendmentClaimedAt','amendmentIntentSha256','promotionReceiptSha256','verifiedImageReceiptSha256','preparedReceiptSha256','releaseAuthority'}

def evidence(raw,vr,original,vs,frozen,ir,continuation_evidence,continuation_permission,now):
 e=signed(raw,EVIDENCE,vr);require(fields(e,E_FIELDS) and e['protocol']==EVIDENCE and e['kind']=='root-claimed-supervisor-promotion-amendment-no-release' and e['releaseAuthority'] is False and matches(TICKET,e['ticket']) and all(matches(HEX64,e[k]) for k in e if k.endswith('Sha256') or k in ('oldNodeId','newNodeId')) and all(matches(HEX40,e[k]) for k in ('reviewedAmendmentSourceSha','reviewedAmendmentTreeSha')) and matches(IMAGE,e['newNodeImage']) and e['remainingAction']==REMAINING and e['oldClaimSha256']!=e['newClaimSha256'] and e['oldNodeId']!=e['newNodeId'],'emergency-amendment-evidence-shape')
 require(type(now)is int and type(e['observedAt'])is int and type(e['originalClaimedAt'])is int and type(e['continuationClaimedAt'])is int and e['observedAt']<=now<=e['observedAt']+3600,'emergency-amendment-evidence-window')
 c,ce=old_owner(continuation_permission,vs,continuation_evidence,vr,original,frozen,ir,e['continuationClaimedAt']);_identity(e['priorIdentity'],True);_,f=original_approval(original,vs,frozen,vr,e['originalClaimedAt'])
 require(e['observedAt']>=c['expiresAt'] and e['ticket']==c['ticket'] and e['originalApprovalSha256']==sha(original)==ce['originalApprovalSha256'] and e['originalClaimedAt']==ce['originalClaimedAt'] and e['continuationEvidenceSha256']==sha(continuation_evidence) and e['continuationApprovalSha256']==sha(continuation_permission) and e['verifiedImageReceiptSha256']==sha(ir) and e['newNodeImage']==ce['newNodeImage'] and e['priorIdentity']==ce['priorIdentity'] and e['oldClaimSha256']==ce['priorIdentity']['claimSha256'] and e['oldNodeId']==f['nodeId'] and e['newTopologySha256']!=ce['priorIdentity']['topologySha256'] and all(e[k]==ce[k] for k in ('reviewSha256','oldProfileSha256','parentRootReceiptSha256','parentActivationCompleteSha256')),'emergency-amendment-original-binding');return e

def owner(raw,vs,evraw,vr,original,frozen,ir,ce,ca,now):
 e=evidence(evraw,vr,original,vs,frozen,ir,ce,ca,now);a=signed(raw,OWNER,vs);require(fields(a,O_FIELDS) and a['protocol']==OWNER and a['action']=='finish-exact-claimed-supervisor-rotate-and-publish' and a['amendmentEvidenceSha256']==sha(evraw) and all(a[k]==e[k] for k in PINS) and e['observedAt']<=a['approvedAt'] and window(a,now,3600) and a['expiresAt']<=e['observedAt']+3600,'emergency-amendment-owner');return a,e

class AmendmentCapability:
 def __init__(self,original,vs,frozen,vr,ir,cp,ce,ca,evraw,permission,clock):
  p,e=owner(permission,vs,evraw,vr,original,frozen,ir,ce,ca,clock());old=ContinuationPromotion(original,vs,frozen,vr,ir,cp,ce,ca,lambda:e['continuationClaimedAt']);require(sha(canonical(old.plan))==e['planSha256'],'emergency-amendment-exact-original-plan');self.plan=old.plan;self.oldEvidence=old.evidence;self.evidence=e;self.permission=p;self.clock=clock
 def check(self,plan):
  now=self.clock();require(plan==self.plan and self.permission['approvedAt']<=now<self.permission['expiresAt'] and now<=self.evidence['observedAt']+3600,'emergency-amendment-exact-plan-window');return True
 def start_window(self):
  self.check(self.plan);require(self.clock()+600<=self.permission['expiresAt'],'emergency-amendment-insufficient-time-before-claim');return True

def completion(raw,vr,permission,vs,evraw,original,frozen,ir,ce,ca,prepared_raw):
 c=signed(raw,COMPLETE,vr);require(fields(c,C_FIELDS) and c['protocol']==COMPLETE and c['kind']=='root-claimed-supervisor-promotion-amended-no-release' and c['releaseAuthority'] is False and all(matches(HEX64,c[k]) for k in c if k.endswith('Sha256')),'emergency-amendment-complete-shape');p,e=owner(permission,vs,evraw,vr,original,frozen,ir,ce,ca,c['amendmentClaimedAt']);require(c['amendmentClaimedAt']+600<=p['expiresAt'] and c['ticket']==p['ticket'] and c['originalApprovalSha256']==sha(original) and c['originalClaimedAt']==e['originalClaimedAt'] and c['continuationEvidenceSha256']==sha(ce) and c['continuationApprovalSha256']==sha(ca) and c['continuationClaimedAt']==e['continuationClaimedAt'] and c['amendmentEvidenceSha256']==sha(evraw) and c['amendmentApprovalSha256']==sha(permission) and c['verifiedImageReceiptSha256']==sha(ir) and c['preparedReceiptSha256']==sha(prepared_raw),'emergency-amendment-complete-binding');return c
