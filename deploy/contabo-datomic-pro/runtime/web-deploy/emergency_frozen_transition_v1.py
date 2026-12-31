"""Distinct signed emergency image successor receipts, no generic release.
Pure verifiers are importable by the normal root's exact limited manifest.
"""
from plan_contract import fields,require,sha,matches,HEX64,HEX40,IMAGE
from lifecycle_v2 import _identity,checkpoint,covers
from prior_restore_reconciliation_v2 import signed
from emergency_frozen_authority_v1 import PROTOCOL,O_FIELDS,approval
from emergency_witness_image_v1 import BASE_IMAGE,BASE_SOURCE,FIXED_SOURCE,OLD,NEW
from coherent_frozen_transition_v2 import sign,window,hashes
IMAGE_DOMAIN=PROTOCOL+'-image';PREPARED=PROTOCOL+'-prepared';START=PROTOCOL+'-start';READY=PROTOCOL+'-ready';ACK=PROTOCOL+'-activate';COMPLETE=PROTOCOL+'-complete';RESUME=PROTOCOL+'-resume'
IMAGE_FIELDS={'protocol','kind','ticket','ownerApprovalSha256','frozenEvidenceSha256','artifactSha256','status','sourceSha','version','oldImage','newImage','oldSupervisorSha256','newSupervisorSha256','copyLayerSha256','releaseAuthority'}
PREPARED_FIELDS=O_FIELDS-{'protocol','action','approvedAt','expiresAt'}|{'protocol','kind','approvalSha256','claimedAt','oldProfileSha256','current','checkpoint','stage','startSha256','releaseProofSha256','controllerSha256','sealSha256','imageReceiptSha256','oldNodeId','newNodeId','newNodeImage','newProfileSha256','newBaselineSha256','newHostProfileSha256','newExporterSha256','unchangedKeysSha256','maintenanceEvidenceSha256'}
START_FIELDS={'protocol','action','ticket','preparedReceiptSha256','oldProfileSha256','newProfileSha256','claimSha256','enrollmentSha256','stage','startSha256','releaseProofSha256','approvedAt','expiresAt','releaseAuthority','emergencyImageAuthority'}
READY_FIELDS=PREPARED_FIELDS|{'preparedReceiptSha256','startApprovalSha256','startClaimedAt','readyEvidenceSha256','physicalEvidenceSha256','ready','writerOpen','sourceRetired','telemetryReady'}
ACTIVATION_PINS={'ticket','oldProfileSha256','newProfileSha256','newBaselineSha256','newHostProfileSha256','newNormalCodeManifestSha256','newIndependentCodeManifestSha256','reviewedBuilderTreeSha','unchangedKeysSha256','frozenEvidenceSha256','imageReceiptSha256','parentRootReceiptSha256','parentActivationCompleteSha256','releaseAuthority'}
ACK_FIELDS=ACTIVATION_PINS|{'protocol','action','readyReceiptSha256','approvedAt','expiresAt'}
COMPLETE_FIELDS=ACTIVATION_PINS|{'protocol','kind','readyReceiptSha256','ackSha256','claimedAt','oldNormalArchiveSha256','oldIndependentArchiveSha256'}
RESUME_FIELDS=ACTIVATION_PINS|{'protocol','action','readyReceiptSha256','activationCompleteSha256','approvedAt','expiresAt'}

def image(raw,vr,owner,p):
    r=signed(raw,IMAGE_DOMAIN,vr)
    require(fields(r,IMAGE_FIELDS) and hashes(r) and r['protocol']==IMAGE_DOMAIN and r['kind']=='root-emergency-supervisor-only-image-verified' and r['ticket']==p['ticket'] and r['ownerApprovalSha256']==sha(owner) and all(r[k]==p[k] for k in ('frozenEvidenceSha256','artifactSha256')) and r['status']=='EMERGENCY_SUPERVISOR_ONLY_IMAGE_VERIFIED_NO_RELEASE' and r['sourceSha']==FIXED_SOURCE and r['version']=='v0.24.5' and r['oldImage']==BASE_IMAGE and matches(IMAGE,r['newImage']) and r['newImage']!=BASE_IMAGE and r['oldSupervisorSha256']==OLD and r['newSupervisorSha256']==NEW and r['releaseAuthority'] is False,'emergency-image-root-proof')
    return r

def prepared(raw,vr,owner,vs,evidence,image_raw):
    r=signed(raw,PREPARED,vr);p,e=approval(owner,vs,evidence,vr,r['claimedAt']);im=image(image_raw,vr,owner,p)
    require(fields(r,PREPARED_FIELDS) and hashes(r) and r['protocol']==PREPARED and r['kind']=='root-emergency-supervisor-image-readmitted-frozen' and r['approvalSha256']==sha(owner) and all(r[k]==p[k] for k in O_FIELDS-{'protocol','action','approvedAt','expiresAt'}) and r['releaseAuthority'] is False and r['stage'].startswith('release-') and matches(HEX64,r['stage'][8:]) and r['oldProfileSha256']==p['profileSha256'] and r['newProfileSha256']!=p['profileSha256'] and r['newBaselineSha256']!=p['oldBaselineSha256'] and r['oldNodeId']==e['nodeId'] and matches(HEX64,r['newNodeId']) and r['newNodeId'] not in (e['nodeId'],e['writerId']) and r['newNodeImage']==im['newImage'] and r['imageReceiptSha256']==sha(image_raw),'emergency-prepared-result')
    _identity(r['current'],True);checkpoint(r['checkpoint']);require(covers(r['checkpoint'],e['checkpointFloor']),'emergency-prepared-checkpoint')
    i=e['priorIdentity'];c=r['current'];require(c['revision']==FIXED_SOURCE and c['version']==i['version'] and c['schemaSha256']==i['schemaSha256'] and c['images']=={**i['images'],'node':im['newImage']} and all(c[k]!=i[k] for k in ('claimSha256','enrollmentSha256','topologySha256')),'emergency-prepared-identity');return r

def start(raw,vs,prepared_raw,vr,owner,evidence,image_raw,now):
    r=prepared(prepared_raw,vr,owner,vs,evidence,image_raw);p=signed(raw,START,vs)
    require(fields(p,START_FIELDS) and hashes(p) and p['protocol']==START and p['action']=='start-exact-emergency-supervisor-image' and p['emergencyImageAuthority'] is True and p['preparedReceiptSha256']==sha(prepared_raw) and p['ticket']==r['ticket'] and p['oldProfileSha256']==r['profileSha256'] and p['newProfileSha256']==r['newProfileSha256'] and p['claimSha256']==r['current']['claimSha256'] and p['enrollmentSha256']==r['current']['enrollmentSha256'] and all(p[k]==r[k] for k in ('stage','startSha256','releaseProofSha256')) and p['releaseAuthority'] is False and r['claimedAt']<=p['approvedAt'] and window(p,now),'emergency-start-owner');return p

def ready(raw,vr,prepared_raw,owner,vs,evidence,image_raw,start_raw):
    r=signed(raw,READY,vr);q=prepared(prepared_raw,vr,owner,vs,evidence,image_raw);start(start_raw,vs,prepared_raw,vr,owner,evidence,image_raw,r['startClaimedAt'])
    require(fields(r,READY_FIELDS) and hashes(r) and r['protocol']==READY and r['kind']=='root-emergency-supervisor-image-ready' and all(r[k]==q[k] for k in PREPARED_FIELDS-{'protocol','kind'}) and r['preparedReceiptSha256']==sha(prepared_raw) and r['startApprovalSha256']==sha(start_raw) and all(r[k] is True for k in ('ready','writerOpen','sourceRetired','telemetryReady')) and r['releaseAuthority'] is False,'emergency-ready');return r

def pins(r):return {k:r['profileSha256'] if k=='oldProfileSha256' else r[k] for k in ACTIVATION_PINS}
def ack(raw,vs,ready_raw,r,now):
    a=signed(raw,ACK,vs);require(fields(a,ACK_FIELDS) and hashes(a) and a['protocol']==ACK and a['action']=='activate-emergency-supervisor-epoch' and a['readyReceiptSha256']==sha(ready_raw) and all(a[k]==v for k,v in pins(r).items()) and window(a,now) and r['startClaimedAt']<=a['approvedAt'],'emergency-activation-ack');return a
def completion(raw,vr,ack_raw,vs,ready_raw,r):
    c=signed(raw,COMPLETE,vr);a=ack(ack_raw,vs,ready_raw,r,c['claimedAt']);require(fields(c,COMPLETE_FIELDS) and hashes(c) and c['protocol']==COMPLETE and c['kind']=='root-emergency-supervisor-epoch-active' and c['ackSha256']==sha(ack_raw) and all(c[k]==a[k] for k in ACTIVATION_PINS|{'readyReceiptSha256'}),'emergency-activation-complete');return c
def resume(raw,vi,complete_raw,c,now):
    p=signed(raw,RESUME,vi);require(fields(p,RESUME_FIELDS) and hashes(p) and p['protocol']==RESUME and p['action']=='resume-emergency-supervisor-epoch' and all(p[k]==c[k] for k in ACTIVATION_PINS|{'readyReceiptSha256'}) and p['activationCompleteSha256']==sha(complete_raw) and c['claimedAt']<=p['approvedAt'] and window(p,now,300),'emergency-resume');return p
