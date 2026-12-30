"""Two owner decisions for a typed incident/guard maintenance transition.
The first decision authorizes only the pinned same-holder correction. The
root signs a final READY receipt after fresh frozen/release/native proof;
the second authorizes only executor epoch installation and conditional CAS.
No failed candidate, arbitrary executable, key rotation or candidate release."""
import base64,os
from plan_contract import canonical,decode,fields,matches,require,sha,HEX40,HEX64,TICKET
from lifecycle_v2 import checkpoint,covers
from prior_restore_reconciliation_v2 import signed
from runtime_incident_evidence_v1 import continuity,validate as incident
PROTOCOL='odisseu-contabo-runtime-incident-transition-v1'
ROOT=PROTOCOL+'-root';ACK=PROTOCOL+'-activate';COMPLETE=PROTOCOL+'-complete';RESUME=PROTOCOL+'-resume'
REQUEST={'oldProfileSha256','parentRootReceiptSha256','parentActivationCompleteSha256','normalLineageSha256','normalPriorReleaseReceiptSha256','incidentEvidenceSha256','oldPriorIdentity','repairedPriorIdentity','oldHostCodeManifestSha256','newHostCodeManifestSha256','oldNormalCodeManifestSha256','newNormalCodeManifestSha256','oldIndependentCodeManifestSha256','newIndependentCodeManifestSha256','oldBaselineSha256','oldBuilderTreeSha','newBuilderTreeSha','reviewedSourceSha','oldTemplateSha256','guardedTemplateSha256','unchangedKeysSha256','operation','releaseAuthority'}
APPROVAL=REQUEST|{'protocol','action','ticket','approvedAt','expiresAt'}
ROOT_FIELDS=REQUEST|{'protocol','kind','ticket','approvalSha256','claimedAt','current','checkpoint','maintenanceEvidenceSha256','newProfileSha256','newBaselineSha256','newEvidenceSha256','physicalEvidenceSha256'}
PINS={'ticket','rootReceiptSha256','oldProfileSha256','newProfileSha256','newBaselineSha256','newNormalCodeManifestSha256','newIndependentCodeManifestSha256','newHostCodeManifestSha256','newBuilderTreeSha','newEvidenceSha256','unchangedKeysSha256','releaseAuthority'}
ACK_FIELDS=PINS|{'protocol','action','approvedAt','expiresAt'}
COMPLETE_FIELDS=PINS|{'protocol','kind','ackSha256','oldNormalArchiveSha256','oldIndependentArchiveSha256','claimedAt'}
RESUME_FIELDS=PINS|{'protocol','action','approvalSha256','ackSha256','activationCompleteSha256','approvedAt','expiresAt'}

def pins(p):return all(matches(HEX64,v) for k,v in p.items() if k.endswith('Sha256'))
def window(p,now,ttl=1800):return all(type(x) is int for x in (now,p['approvedAt'],p['expiresAt'])) and p['approvedAt']<=now<p['expiresAt']<=p['approvedAt']+ttl

def request(p,e,evidence_sha):
    e=incident(e);require(fields(p,REQUEST) and pins(p) and p['operation']=='install-reviewed-topology-guard' and p['releaseAuthority'] is False and all(matches(HEX40,p[k]) for k in ('oldBuilderTreeSha','newBuilderTreeSha','reviewedSourceSha')),'incident-review-request')
    require(all(p[k]==e[k] for k in ('oldProfileSha256','parentRootReceiptSha256','parentActivationCompleteSha256','oldPriorIdentity')) and p['repairedPriorIdentity']==e['newPriorIdentity'] and p['incidentEvidenceSha256']==evidence_sha,'incident-review-evidence')
    for old,new in (('oldHostCodeManifestSha256','newHostCodeManifestSha256'),('oldNormalCodeManifestSha256','newNormalCodeManifestSha256'),('oldIndependentCodeManifestSha256','newIndependentCodeManifestSha256'),('oldTemplateSha256','guardedTemplateSha256'),('oldBuilderTreeSha','newBuilderTreeSha')):require(p[old]!=p[new],'incident-review-no-change')
    return p

def approval(raw,verify,now,e,evidence_sha):
    p=signed(raw,PROTOCOL,verify);require(fields(p,APPROVAL) and p['protocol']==PROTOCOL and p['action']=='maintain-recovered-prior' and matches(TICKET,p['ticket']) and window(p,now),'incident-maintenance-approval')
    request({k:p[k] for k in REQUEST},e,evidence_sha);return p

def sign(body,domain,signer,verifier):
    b=canonical(body);raw=canonical({'payload':b.decode('ascii'),'signature':base64.b64encode(signer(domain.encode()+b'\n'+b)).decode()});require(signed(raw,domain,verifier)==body,'incident-root-signature');return raw

def result(r,p,e):
    require(fields(r,ROOT_FIELDS) and pins(r) and r['protocol']==ROOT and r['kind']=='root-runtime-incident-maintained-no-release' and r['ticket']==p['ticket'] and all(r[k]==p[k] for k in REQUEST) and type(r['claimedAt']) is int and p['approvedAt']<=r['claimedAt']<p['expiresAt'] and r['oldProfileSha256']!=r['newProfileSha256'] and r['oldBaselineSha256']!=r['newBaselineSha256'],'incident-root-result')
    continuity(p['repairedPriorIdentity'],r['current'],False);require(r['current']['claimSha256']!=e['oldPriorIdentity']['claimSha256'] and r['current']['enrollmentSha256']!=e['oldPriorIdentity']['enrollmentSha256'] and covers(r['checkpoint'],e['checkpoint']),'incident-result-continuity')
    return r

def root_receipt(raw,verify_root,approval_raw,verify_site,e,evidence_sha):
    r=signed(raw,ROOT,verify_root);p=approval(approval_raw,verify_site,r['claimedAt'],e,evidence_sha);require(r['approvalSha256']==sha(approval_raw),'incident-root-owner-pin');return result(r,p,e)

def ack(raw,verify_site,root_raw,verify_root,approval_raw,e,evidence_sha,now):
    r=root_receipt(root_raw,verify_root,approval_raw,verify_site,e,evidence_sha);a=signed(raw,ACK,verify_site)
    require(fields(a,ACK_FIELDS) and pins(a) and a['protocol']==ACK and a['action']=='activate-incident-epoch' and a['rootReceiptSha256']==sha(root_raw) and all(a[k]==r[k] for k in PINS-{'rootReceiptSha256'}) and window(a,now) and r['claimedAt']<=a['approvedAt'],'incident-activation-ack');return a

def completion(raw,verify_root,ack_raw,verify_site,root_raw,approval_raw,e,evidence_sha):
    c=signed(raw,COMPLETE,verify_root);a=ack(ack_raw,verify_site,root_raw,verify_root,approval_raw,e,evidence_sha,c['claimedAt']);require(fields(c,COMPLETE_FIELDS) and pins(c) and c['protocol']==COMPLETE and c['kind']=='root-runtime-incident-epoch-active-no-release' and c['ackSha256']==sha(ack_raw) and all(c[k]==a[k] for k in PINS),'incident-completion');return c

def resume(raw,verify_independent,completion_raw,verify_root,ack_raw,verify_site,root_raw,approval_raw,e,evidence_sha,now):
    c=completion(completion_raw,verify_root,ack_raw,verify_site,root_raw,approval_raw,e,evidence_sha);p=signed(raw,RESUME,verify_independent)
    require(fields(p,RESUME_FIELDS) and pins(p) and p['protocol']==RESUME and p['action']=='resume-incident-epoch' and p['ackSha256']==sha(ack_raw) and p['approvalSha256']==sha(approval_raw) and p['activationCompleteSha256']==sha(completion_raw) and all(p[k]==c[k] for k in PINS) and window(p,now,300) and c['claimedAt']<=p['approvedAt'],'incident-resume');return p
