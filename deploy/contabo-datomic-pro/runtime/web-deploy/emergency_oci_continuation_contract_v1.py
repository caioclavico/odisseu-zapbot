"""Fresh typed owner authority for an already claimed immutable emergency image.
No original approval clock substitution for new physical operations.
"""
from plan_contract import canonical,require,fields,sha,matches,HEX64,HEX40,IMAGE,TICKET
from prior_restore_reconciliation_v2 import signed
from emergency_frozen_authority_v1 import PROTOCOL,approval,FrozenPromotion
from emergency_frozen_transition_v1 import image
from lifecycle_v2 import _identity
from coherent_frozen_transition_v2 import window
EVIDENCE=PROTOCOL+'-continuation-evidence';OWNER=PROTOCOL+'-continuation';COMPLETE=PROTOCOL+'-continuation-complete'
PINS={'ticket','reviewSha256','originalApprovalSha256','originalClaimedAt','originalJournalIntentSha256','imageBuildIntentSha256','imageArchiveSha256','verifiedImageReceiptSha256','oldProfileSha256','priorIdentity','parentRootReceiptSha256','parentActivationCompleteSha256','frozenEvidenceSha256','reviewedVerifierSha256','reviewedVerifierSourceSha','reviewedVerifierTreeSha','reviewedVerifierArtifactSha256','newNodeImage','releaseAuthority'}
E_FIELDS=PINS|{'protocol','kind','observedAt'}
O_FIELDS=PINS|{'protocol','action','continuationEvidenceSha256','approvedAt','expiresAt'}
C_FIELDS={'protocol','kind','ticket','originalApprovalSha256','continuationEvidenceSha256','continuationApprovalSha256','originalClaimedAt','continuationClaimedAt','continuationIntentSha256','promotionReceiptSha256','verifiedImageReceiptSha256','preparedReceiptSha256','releaseAuthority'}

def evidence(raw,vr,original,vs,frozen,ir,now):
 e=signed(raw,EVIDENCE,vr);require(fields(e,E_FIELDS) and e['protocol']==EVIDENCE and e['kind']=='root-claimed-supervisor-promotion-continuation-no-release' and e['releaseAuthority'] is False and matches(TICKET,e['ticket']) and all(matches(HEX64,e[k]) for k in e if k.endswith('Sha256')) and all(matches(HEX40,e[k]) for k in ('reviewedVerifierSourceSha','reviewedVerifierTreeSha')) and matches(IMAGE,e['newNodeImage']),'emergency-continuation-evidence-shape')
 require(type(now)is int and type(e['observedAt'])is int and type(e['originalClaimedAt'])is int and e['observedAt']<=now<=e['observedAt']+1800,'emergency-continuation-evidence-window')
 p,f=approval(original,vs,frozen,vr,e['originalClaimedAt']);i=image(ir,vr,original,p);_identity(e['priorIdentity'],True)
 require(e['observedAt']>=p['expiresAt'] and e['ticket']==p['ticket'] and e['originalApprovalSha256']==sha(original) and e['reviewSha256']==sha(canonical({k:v for k,v in p.items() if k not in ('action','ticket','approvedAt','expiresAt')})) and e['frozenEvidenceSha256']==sha(frozen) and e['verifiedImageReceiptSha256']==sha(ir) and e['newNodeImage']==i['newImage'] and e['priorIdentity']==f['priorIdentity'] and e['oldProfileSha256']==p['profileSha256'] and all(e[k]==p[k] for k in ('parentRootReceiptSha256','parentActivationCompleteSha256')),'emergency-continuation-original-binding')
 return e

def owner(raw,vs,evraw,vr,original,frozen,ir,now):
 e=evidence(evraw,vr,original,vs,frozen,ir,now);p=signed(raw,OWNER,vs)
 require(fields(p,O_FIELDS) and p['protocol']==OWNER and p['action']=='finish-exact-claimed-supervisor-promotion' and p['continuationEvidenceSha256']==sha(evraw) and all(p[k]==e[k] for k in PINS) and e['observedAt']<=p['approvedAt'] and window(p,now,1800) and p['expiresAt']<=e['observedAt']+1800,'emergency-continuation-owner');return p,e

class ContinuationPromotion:
 """Exact original physical plan, fresh signed separate authority at every check."""
 def __init__(self,original,vs,frozen,vr,ir,cp,evraw,permission,clock):
  now=clock();p,e=owner(permission,vs,evraw,vr,original,frozen,ir,now);old=FrozenPromotion(original,vs,frozen,vr,lambda:e['originalClaimedAt'],ir,cp)
  self.plan=old.plan;self.evidence=old.evidence;self.owner=old.owner;self.clock=clock;self.permission=p;self.continuationEvidence=e
 def check(self,plan):
  now=self.clock();require(plan==self.plan and self.permission['approvedAt']<=now<self.permission['expiresAt'] and now<=self.continuationEvidence['observedAt']+1800,'emergency-continuation-exact-plan-window');return True

def completion(raw,vr,permission,vs,evraw,original,frozen,ir,prepared_raw):
 c=signed(raw,COMPLETE,vr);require(fields(c,C_FIELDS) and c['protocol']==COMPLETE and c['kind']=='root-claimed-supervisor-promotion-continued-no-release' and c['releaseAuthority'] is False and all(matches(HEX64,c[k]) for k in c if k.endswith('Sha256')),'emergency-continuation-complete-shape');p,e=owner(permission,vs,evraw,vr,original,frozen,ir,c['continuationClaimedAt']);require(c['ticket']==p['ticket'] and c['originalApprovalSha256']==sha(original) and c['continuationEvidenceSha256']==sha(evraw) and c['continuationApprovalSha256']==sha(permission) and c['originalClaimedAt']==e['originalClaimedAt'] and c['verifiedImageReceiptSha256']==sha(ir) and c['preparedReceiptSha256']==sha(prepared_raw),'emergency-continuation-complete-binding');return c
