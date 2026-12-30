"""Signed reconciliation of completed same-boot runtime fence plus code-only
executor maintenance. The old-to-new physical authority must already be
verified; no fresh claim, data change, holder stop or fake candidate."""
from plan_contract import canonical,fields,matches,require,sha,HEX40,HEX64,TICKET
from lifecycle_v2 import _identity
from prior_restore_reconciliation_v2 import signed
from runtime_incident_transition_v1 import sign,window,pins

PROTOCOL='odisseu-contabo-executor-code-runtime-reconcile-v1'
ROOT=PROTOCOL+'-root';ACK=PROTOCOL+'-activate';COMPLETE=PROTOCOL+'-complete';RESUME=PROTOCOL+'-resume'
REQUEST={'oldProfileSha256','parentRootReceiptSha256','parentActivationCompleteSha256','priorIdentity','normalLineageSha256','normalPriorReleaseReceiptSha256','oldNormalCodeManifestSha256','newNormalCodeManifestSha256','oldIndependentCodeManifestSha256','newIndependentCodeManifestSha256','oldBaselineSha256','newBaselineSha256','oldBuilderTreeSha','newBuilderTreeSha','reviewedSourceSha','newProfileSha256','physicalEvidenceSha256','unchangedKeysSha256','newEvidenceSha256','releaseAuthority'}
REQUEST|={'previousPriorIdentity','runtimeFenceEvidenceSha256','newHostProfileSha256'}
APPROVAL=REQUEST|{'protocol','action','ticket','approvedAt','expiresAt'}
ROOT_FIELDS=REQUEST|{'protocol','kind','ticket','approvalSha256','claimedAt','current'}
PINS={'ticket','rootReceiptSha256','oldProfileSha256','newProfileSha256','newBaselineSha256','newNormalCodeManifestSha256','newIndependentCodeManifestSha256','newBuilderTreeSha','newEvidenceSha256','unchangedKeysSha256','releaseAuthority'}
PINS|={'runtimeFenceEvidenceSha256','newHostProfileSha256'}
ACK_FIELDS=PINS|{'protocol','action','approvedAt','expiresAt'}
COMPLETE_FIELDS=PINS|{'protocol','kind','ackSha256','oldNormalArchiveSha256','oldIndependentArchiveSha256','claimedAt'}
RESUME_FIELDS=PINS|{'protocol','action','approvalSha256','ackSha256','activationCompleteSha256','approvedAt','expiresAt'}
def request(p):
    require(fields(p,REQUEST) and pins(p) and all(matches(HEX40,p[k]) for k in ('oldBuilderTreeSha','newBuilderTreeSha','reviewedSourceSha')) and p['releaseAuthority'] is False,'executor-code-review')
    from runtime_incident_evidence_v1 import continuity
    continuity(p['previousPriorIdentity'],p['priorIdentity'],False)
    require(p['normalLineageSha256']==sha(b'[]') and p['normalPriorReleaseReceiptSha256']==p['parentRootReceiptSha256'],'executor-code-empty-epoch')
    require(all(p[a]!=p[b] for a,b in (('oldProfileSha256','newProfileSha256'),('oldBaselineSha256','newBaselineSha256'),('oldNormalCodeManifestSha256','newNormalCodeManifestSha256'),('oldIndependentCodeManifestSha256','newIndependentCodeManifestSha256'),('oldBuilderTreeSha','newBuilderTreeSha'))),'executor-code-no-change')
    return p
def evidence_digest(p,host_sha,evidence_sha):
    require(matches(HEX64,host_sha) and matches(HEX64,evidence_sha) and host_sha==p['newHostProfileSha256'],'executor-code-evidence-pins')
    return sha(canonical({'newProfileSha256':p['newProfileSha256'],'newHostProfileSha256':host_sha,'evidenceSha256':evidence_sha,'newBaselineSha256':p['newBaselineSha256'],'newNormalCodeManifestSha256':p['newNormalCodeManifestSha256'],'newIndependentCodeManifestSha256':p['newIndependentCodeManifestSha256'],'physicalEvidenceSha256':p['physicalEvidenceSha256'],'runtimeFenceEvidenceSha256':p['runtimeFenceEvidenceSha256'],'previousPriorIdentity':p['previousPriorIdentity'],'priorIdentity':p['priorIdentity'],'builderTreeSha':p['newBuilderTreeSha'],'reviewedSourceSha':p['reviewedSourceSha'],'releaseAuthority':False}))
def approval(raw,verify_site,now):
    p=signed(raw,PROTOCOL,verify_site);require(fields(p,APPROVAL) and p['protocol']==PROTOCOL and p['action']=='install-reviewed-executor-code' and matches(TICKET,p['ticket']) and window(p,now),'executor-code-owner-approval')
    request({k:p[k] for k in REQUEST});return p
def result(r,p):
    require(fields(r,ROOT_FIELDS) and pins(r) and r['protocol']==ROOT and r['kind']=='root-executor-code-staged-no-release' and r['ticket']==p['ticket'] and r['current']==p['priorIdentity'] and all(r[k]==p[k] for k in REQUEST) and type(r['claimedAt']) is int and p['approvedAt']<=r['claimedAt']<p['expiresAt'],'executor-code-root-result');return r
def root_receipt(raw,verify_root,owner,verify_site):
    r=signed(raw,ROOT,verify_root);p=approval(owner,verify_site,r['claimedAt']);require(r['approvalSha256']==sha(owner),'executor-code-owner-pin');return result(r,p)
def ack(raw,verify_site,root_raw,verify_root,approval_raw,now):
    r=root_receipt(root_raw,verify_root,approval_raw,verify_site);a=signed(raw,ACK,verify_site)
    require(fields(a,ACK_FIELDS) and pins(a) and a['protocol']==ACK and a['action']=='activate-executor-code-epoch' and a['rootReceiptSha256']==sha(root_raw) and all(a[k]==r[k] for k in PINS-{'rootReceiptSha256'}) and window(a,now) and r['claimedAt']<=a['approvedAt'],'executor-code-ack');return a
def completion(raw,verify_root,ack_raw,verify_site,root_raw,approval_raw):
    c=signed(raw,COMPLETE,verify_root);a=ack(ack_raw,verify_site,root_raw,verify_root,approval_raw,c['claimedAt'])
    require(fields(c,COMPLETE_FIELDS) and pins(c) and c['protocol']==COMPLETE and c['kind']=='root-executor-code-active-no-release' and c['ackSha256']==sha(ack_raw) and all(c[k]==a[k] for k in PINS),'executor-code-completion');return c
def resume(raw,verify_independent,completion_raw,verify_root,ack_raw,verify_site,root_raw,approval_raw,now):
    c=completion(completion_raw,verify_root,ack_raw,verify_site,root_raw,approval_raw);p=signed(raw,RESUME,verify_independent)
    require(fields(p,RESUME_FIELDS) and pins(p) and p['protocol']==RESUME and p['action']=='resume-executor-code-epoch' and p['ackSha256']==sha(ack_raw) and p['approvalSha256']==sha(approval_raw) and p['activationCompleteSha256']==sha(completion_raw) and all(p[k]==c[k] for k in PINS) and window(p,now,300) and c['claimedAt']<=p['approvedAt'],'executor-code-resume');return p


def verified_evidence(raw,verify_root,p,minimum_checkpoint):
    """Verify exact normal root signed physical evidence and native floor."""
    from runtime_incident_evidence_v1 import verify
    request(p)
    require(sha(raw)==p['runtimeFenceEvidenceSha256'],'executor-code-runtime-fence-evidence-pin')
    anchor={'profileSha256':p['oldProfileSha256'],'rootReceiptSha256':p['parentRootReceiptSha256'],'activationCompleteSha256':p['parentActivationCompleteSha256']}
    e=verify(raw,verify_root,anchor,p['previousPriorIdentity'],p['priorIdentity'],minimum_checkpoint)
    require(e['classification']=='same-boot-fenced','executor-code-runtime-fence-class')
    return e
