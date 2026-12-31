"""Typed evidence for the frozen guard upgrade and prior-only restart.
No candidate release, generic command, or automatic replay.
"""
import base64
from plan_contract import canonical,fields,require,sha,matches,HEX64
from lifecycle_v2 import _identity,checkpoint,covers
from prior_restore_reconciliation_v2 import signed
from coherent_frozen_host_upgrade_v2 import PROTOCOL,REQUEST,approval
PREPARED=PROTOCOL+'-prepared';START=PROTOCOL+'-start-prior';READY=PROTOCOL+'-ready';ACK=PROTOCOL+'-activate';COMPLETE=PROTOCOL+'-complete';RESUME=PROTOCOL+'-resume'
PREPARED_FIELDS=REQUEST-{'protocol','action','approvedAt','expiresAt'}|{'protocol','kind','approvalSha256','claimedAt','oldProfileSha256','current','checkpoint','stage','startSha256','releaseProofSha256','controllerSha256','sealSha256','maintenanceEvidenceSha256','newProfileSha256','newBaselineSha256','newEvidenceCodeSha256','newHostProfileSha256','newExporterSha256'}
START_FIELDS={'protocol','action','ticket','preparedReceiptSha256','oldProfileSha256','newProfileSha256','claimSha256','enrollmentSha256','stage','startSha256','releaseProofSha256','approvedAt','expiresAt','releaseAuthority'}
READY_FIELDS=PREPARED_FIELDS|{'preparedReceiptSha256','startApprovalSha256','startClaimedAt','readyEvidenceSha256','physicalEvidenceSha256','ready','writerOpen','sourceRetired','telemetryReady'}
ACTIVATION_PINS={'ticket','oldProfileSha256','newProfileSha256','newBaselineSha256','newHostProfileSha256','newNormalCodeManifestSha256','newIndependentCodeManifestSha256','reviewedBuilderTreeSha','unchangedKeysSha256','failedReleaseSha256','failedPlanSha256','releaseAuthority'}
ACK_FIELDS=ACTIVATION_PINS|{'protocol','action','readyReceiptSha256','approvedAt','expiresAt'}
COMPLETE_FIELDS=ACTIVATION_PINS|{'protocol','kind','readyReceiptSha256','ackSha256','claimedAt','oldNormalArchiveSha256','oldIndependentArchiveSha256'}
RESUME_FIELDS=ACTIVATION_PINS|{'protocol','action','readyReceiptSha256','activationCompleteSha256','approvedAt','expiresAt'}
def window(p,now,ttl=1800):
    return type(now) is int and type(p['approvedAt']) is int and type(p['expiresAt']) is int and p['approvedAt']<=now<p['expiresAt']<=p['approvedAt']+ttl
def hashes(p):return all(matches(HEX64,v) for k,v in p.items() if k.endswith('Sha256'))
def sign(body,domain,signer,verify):
    raw=canonical(body);env=canonical({'payload':raw.decode('ascii'),'signature':base64.b64encode(signer(domain.encode()+b'\n'+raw)).decode('ascii')})
    require(signed(env,domain,verify)==body,'coherent-transition-signature');return env
def prepared(raw,vr,owner,vs,evidence,review):
    r=signed(raw,PREPARED,vr);p,e=approval(owner,vs,evidence,vr,r['claimedAt'],review)
    require(fields(r,PREPARED_FIELDS) and hashes(r) and r['protocol']==PREPARED and r['kind']=='root-coherent-prior-readmitted-frozen-no-release' and r['approvalSha256']==sha(owner) and all(r[k]==p[k] for k in REQUEST-{'protocol','action','approvedAt','expiresAt'}) and r['releaseAuthority'] is False and r['stage'].startswith('release-') and matches(HEX64,r['stage'][8:]) and r['oldProfileSha256']==p['profileSha256'] and r['newProfileSha256']!=p['profileSha256'] and r['newBaselineSha256']!=p['oldBaselineSha256'],'coherent-prepared-result')
    _identity(r['current'],True);checkpoint(r['checkpoint']);require(covers(r['checkpoint'],e['checkpointFloor']),'coherent-prepared-native-floor')
    require(all(r['current'][k]==e['frozenIdentity'][k] for k in r['current'] if k not in ('claimSha256','enrollmentSha256')) and all(r['current'][k]!=e['frozenIdentity'][k] for k in ('claimSha256','enrollmentSha256')),'coherent-prepared-identity')
    return r
def start(raw,vs,prepared_raw,vr,owner,evidence,review,now):
    r=prepared(prepared_raw,vr,owner,vs,evidence,review);p=signed(raw,START,vs)
    require(fields(p,START_FIELDS) and hashes(p) and p['protocol']==START and p['action']=='start-exact-frozen-prior-only' and p['preparedReceiptSha256']==sha(prepared_raw) and p['ticket']==r['ticket'] and p['oldProfileSha256']==r['profileSha256'] and p['newProfileSha256']==r['newProfileSha256'] and p['claimSha256']==r['current']['claimSha256'] and p['enrollmentSha256']==r['current']['enrollmentSha256'] and all(p[k]==r[k] for k in ('stage','startSha256','releaseProofSha256')) and p['releaseAuthority'] is False and r['claimedAt']<=p['approvedAt'] and window(p,now),'coherent-start-owner')
    return p
def ready(raw,vr,prepared_raw,owner,vs,evidence,review,start_raw):
    r=signed(raw,READY,vr);q=prepared(prepared_raw,vr,owner,vs,evidence,review);p=start(start_raw,vs,prepared_raw,vr,owner,evidence,review,r['startClaimedAt'])
    require(fields(r,READY_FIELDS) and hashes(r) and r['protocol']==READY and r['kind']=='root-coherent-prior-ready-no-candidate' and all(r[k]==q[k] for k in PREPARED_FIELDS-{'protocol','kind'}) and r['preparedReceiptSha256']==sha(prepared_raw) and r['startApprovalSha256']==sha(start_raw) and all(r[k] is True for k in ('ready','writerOpen','sourceRetired','telemetryReady')) and r['releaseAuthority'] is False,'coherent-ready-result');return r
def pins(r):
    return {k:r['profileSha256'] if k=='oldProfileSha256' else r[k] for k in ACTIVATION_PINS}
def ack(raw,vs,ready_raw,r,now):
    a=signed(raw,ACK,vs);require(fields(a,ACK_FIELDS) and hashes(a) and a['protocol']==ACK and a['action']=='activate-coherent-prior-epoch' and a['readyReceiptSha256']==sha(ready_raw) and all(a[k]==v for k,v in pins(r).items()) and window(a,now) and r['startClaimedAt']<=a['approvedAt'],'coherent-activation-ack');return a
def completion(raw,vr,ack_raw,vs,ready_raw,r):
    c=signed(raw,COMPLETE,vr);a=ack(ack_raw,vs,ready_raw,r,c['claimedAt'])
    require(fields(c,COMPLETE_FIELDS) and hashes(c) and c['protocol']==COMPLETE and c['kind']=='root-coherent-prior-epoch-active-no-release' and c['ackSha256']==sha(ack_raw) and all(c[k]==a[k] for k in ACTIVATION_PINS|{'readyReceiptSha256'}),'coherent-activation-completion');return c
def resume(raw,verify_independent,complete_raw,c,now):
    p=signed(raw,RESUME,verify_independent);require(fields(p,RESUME_FIELDS) and hashes(p) and p['protocol']==RESUME and p['action']=='resume-coherent-prior-epoch' and all(p[k]==c[k] for k in ACTIVATION_PINS|{'readyReceiptSha256'}) and p['activationCompleteSha256']==sha(complete_raw) and c['claimedAt']<=p['approvedAt'] and window(p,now,300),'coherent-resume-approval');return p
