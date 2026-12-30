"""Explicit owner-authorized healthy checkpoint. Never a candidate release,
failed-release reconciliation or trust/key transition. A segment is compacted
only after root verified every signed ancestor and normal successful edge.
"""
import base64,os
from plan_contract import canonical,decode,fields,require,matches,sha,HEX40,HEX64,TICKET
from lifecycle_v2 import _identity
from phase_journal import Journal
from prior_restore_reconciliation_v2 import signed
PROTOCOL='odisseu-contabo-healthy-checkpoint-v5'
ROOT_PROTOCOL=PROTOCOL+'-root';ACK_PROTOCOL=PROTOCOL+'-activate';COMPLETE_PROTOCOL=PROTOCOL+'-complete';RESUME_PROTOCOL=PROTOCOL+'-resume'
REQUEST={'oldProfileSha256','parentRootReceiptSha256','parentActivationCompleteSha256','priorIdentity','normalLineageSha256','normalPriorReleaseReceiptSha256','oldBaselineSeedSha256','oldBaselineSha256','newBaselineSha256','normalCodeManifestSha256','independentCodeManifestSha256','builderTreeSha','reviewedSourceSha','newProfileSha256','newEvidenceSha256','ancestorDepth','ancestorEvidenceSha256','reason','releaseAuthority'}
APPROVAL=REQUEST|{'protocol','action','ticket','approvedAt','expiresAt'}
ROOT_FIELDS=REQUEST|{'protocol','kind','ticket','approvalSha256','claimedAt','physicalEvidenceSha256','current'}
PINS={'ticket','rootReceiptSha256','oldProfileSha256','newProfileSha256','normalCodeManifestSha256','independentCodeManifestSha256','newBaselineSha256','builderTreeSha','ancestorEvidenceSha256','releaseAuthority'}
ACK_FIELDS=PINS|{'protocol','action','approvedAt','expiresAt'}
COMPLETE_FIELDS=PINS|{'protocol','kind','ackSha256','oldEpochArchiveSha256','claimedAt'}
RESUME_FIELDS=PINS|{'protocol','action','approvedAt','expiresAt','ackSha256','activationCompleteSha256','approvalSha256'}
HISTORY_FIELDS={'protocol','oldProfileSha256','newProfileSha256','rootReceiptSha256','activationCompleteSha256'}
MAX_NORMAL=8;MAX_ANCESTORS=8
def hashes(p):return all(matches(HEX64,p[k]) for k in p if k.endswith('Sha256'))
def verify_request(p):
    require(fields(p,REQUEST) and hashes(p) and all(matches(HEX40,p[k]) for k in ('builderTreeSha','reviewedSourceSha')) and p['oldProfileSha256']!=p['newProfileSha256'] and p['releaseAuthority'] is False and type(p['ancestorDepth']) is int and 1<=p['ancestorDepth']<=MAX_ANCESTORS and p['reason'] in ('normal-bound','ancestry-bound'),'checkpoint-request')
    _identity(p['priorIdentity'],True);return p
def history_digest(edges):
    require(type(edges) is list and 1<=len(edges)<=MAX_ANCESTORS and all(fields(e,HISTORY_FIELDS) and hashes(e) and type(e['protocol']) is str and e['oldProfileSha256']!=e['newProfileSha256'] for e in edges) and len({e['newProfileSha256'] for e in edges})==len(edges) and all(a['newProfileSha256']==b['oldProfileSha256'] for a,b in zip(edges,edges[1:])),'checkpoint-ancestor-history')
    return sha(canonical(edges))
def predecessor(p,anchor,lineage,history):
    require(anchor['profileSha256']==p['oldProfileSha256'] and anchor['rootReceiptSha256']==p['parentRootReceiptSha256'] and anchor['activationCompleteSha256']==p['parentActivationCompleteSha256'] and anchor['depth']==p['ancestorDepth']==len(history) and history_digest(history)==p['ancestorEvidenceSha256'] and history[-1]['newProfileSha256']==anchor['profileSha256'] and history[-1]['rootReceiptSha256']==anchor['rootReceiptSha256'] and history[-1]['activationCompleteSha256']==anchor['activationCompleteSha256'],'checkpoint-ancestor-pin')
    edges=lineage['edges'];require(len(edges)<=MAX_NORMAL and lineage['normalLineageSha256']==p['normalLineageSha256']==sha(canonical(edges)) and lineage['normalPriorReleaseReceiptSha256']==p['normalPriorReleaseReceiptSha256'] and sha(lineage['seedBaseline'])==p['oldBaselineSeedSha256'] and sha(lineage['effectiveBaseline'])==p['oldBaselineSha256'] and lineage['current']==p['priorIdentity'],'checkpoint-normal-lineage')
    if edges:require(edges[0]['priorIdentity']==anchor['current'] and edges[0]['previousReceiptSha256']==anchor['rootReceiptSha256'] and edges[-1]['current']==p['priorIdentity'],'checkpoint-normal-anchor')
    else:require(lineage['current']==anchor['current'] and lineage['normalPriorReleaseReceiptSha256']==anchor['rootReceiptSha256'] and p['oldBaselineSeedSha256']==p['oldBaselineSha256'],'checkpoint-empty-normal-lineage')
    require((p['reason']=='normal-bound' and len(edges)==MAX_NORMAL) or (p['reason']=='ancestry-bound' and anchor['depth']>=MAX_ANCESTORS-1),'checkpoint-bound-not-reached')
    return p['priorIdentity']
def approval(raw,verify,now):
    p=signed(raw,PROTOCOL,verify);require(fields(p,APPROVAL) and p['protocol']==PROTOCOL and p['action']=='checkpoint-healthy-prior' and matches(TICKET,p['ticket']) and all(type(x) is int for x in (now,p['approvedAt'],p['expiresAt'])) and p['approvedAt']<=now<p['expiresAt']<=p['approvedAt']+1800,'checkpoint-approved')
    verify_request({k:p[k] for k in REQUEST});return p
def quiet(j):
    require(j.locked and not any(os.path.lexists(j.path/n) for n in ('active.json','candidate-pipeline-active.json')) and not any(j.path.glob('healthy-checkpoint-*-intent.json')) and not any(j.path.glob('*reconcile-*-intent.json')),'checkpoint-pending')
def stage(j,raw,verify_site,observe,verify_new,clock,sign_root,verify_root):
    require(type(j) is Journal,'checkpoint-journal');p=approval(raw,verify_site,clock());name='healthy-checkpoint-'+p['ticket']
    with j.lock():
        quiet(j);anchor,lineage,history,stable=observe(p)
        current=predecessor(p,anchor,lineage,history);require(matches(HEX64,stable) and verify_new(p,anchor,lineage,history,stable)==p['newEvidenceSha256'],'checkpoint-independent-proof')
        at=clock();require(p['approvedAt']<=at<p['expiresAt'],'checkpoint-expired')
        j._write(name+'-intent.json',{'approvalSha256':sha(raw),'claimedAt':at,'physicalEvidenceSha256':stable,'releaseAuthority':False},True)
        require(observe(p)==(anchor,lineage,history,stable) and verify_new(p,anchor,lineage,history,stable)==p['newEvidenceSha256'],'checkpoint-postclaim-drift')
        r={k:p[k] for k in REQUEST};r.update(protocol=ROOT_PROTOCOL,kind='root-healthy-checkpoint-v5-no-release',ticket=p['ticket'],approvalSha256=sha(raw),claimedAt=at,physicalEvidenceSha256=stable,current=current)
        body=canonical(r);env=canonical({'payload':body.decode('ascii'),'signature':base64.b64encode(sign_root(ROOT_PROTOCOL.encode()+b'\n'+body)).decode('ascii')});require(signed(env,ROOT_PROTOCOL,verify_root)==r,'checkpoint-root-signature')
        j._write(name+'-terminal.json',{'envelope':env.decode('ascii'),'envelopeSha256':sha(env)},True);return env
def verify_ack(raw,verify_site,root_raw,verify_root,approval_raw,now,new_baseline,manifest):
    r=signed(root_raw,ROOT_PROTOCOL,verify_root);p=approval(approval_raw,verify_site,r['claimedAt']);a=signed(raw,ACK_PROTOCOL,verify_site)
    require(fields(r,ROOT_FIELDS) and hashes(r) and r['protocol']==ROOT_PROTOCOL and r['kind']=='root-healthy-checkpoint-v5-no-release' and r['ticket']==p['ticket'] and r['approvalSha256']==sha(approval_raw) and all(r[k]==p[k] for k in REQUEST) and r['current']==p['priorIdentity'],'checkpoint-root-pins')
    require(fields(a,ACK_FIELDS) and hashes(a) and a['protocol']==ACK_PROTOCOL and a['action']=='activate-healthy-checkpoint' and a['releaseAuthority'] is False and a['ticket']==p['ticket'] and a['rootReceiptSha256']==sha(root_raw) and all(a[k]==r[k] for k in PINS-{'rootReceiptSha256'}) and a['newBaselineSha256']==sha(new_baseline) and a['normalCodeManifestSha256']==sha(manifest) and all(type(x) is int for x in (now,a['approvedAt'],a['expiresAt'])) and r['claimedAt']<=a['approvedAt']<=now<a['expiresAt']<=a['approvedAt']+1800,'checkpoint-ack')
    return a
def verify_completion(raw,verify_root,ack_raw,verify_site,root_raw,approval_raw,new_baseline,manifest):
    c=signed(raw,COMPLETE_PROTOCOL,verify_root);a=verify_ack(ack_raw,verify_site,root_raw,verify_root,approval_raw,c['claimedAt'],new_baseline,manifest)
    require(fields(c,COMPLETE_FIELDS) and hashes(c) and c['protocol']==COMPLETE_PROTOCOL and c['kind']=='root-healthy-checkpoint-activated-v5-no-release' and c['ackSha256']==sha(ack_raw) and all(c[k]==a[k] for k in PINS),'checkpoint-complete');return c
def verify_resume(raw,verify_independent_site,completion_raw,verify_root,ack_raw,verify_site,root_raw,approval_raw,new_baseline,manifest,now):
    p=signed(raw,RESUME_PROTOCOL,verify_independent_site);c=verify_completion(completion_raw,verify_root,ack_raw,verify_site,root_raw,approval_raw,new_baseline,manifest)
    require(fields(p,RESUME_FIELDS) and hashes(p) and p['protocol']==RESUME_PROTOCOL and p['action']=='resume-healthy-checkpoint' and p['ackSha256']==sha(ack_raw) and p['approvalSha256']==sha(approval_raw) and p['activationCompleteSha256']==sha(completion_raw) and all(p[k]==c[k] for k in PINS) and all(type(x) is int for x in (now,p['approvedAt'],p['expiresAt'])) and c['claimedAt']<=p['approvedAt']<=now<p['expiresAt']<=p['approvedAt']+300,'checkpoint-resume');return p

def reenrollment_evidence(p,anchor,lineage,history,stable,old_profile,new_profile,old_host,new_host,seed,new_baseline,manifest,evidence,baseline_public,baseline_pin,read_slot):
    from github_node_pack_v2 import verify_enrollment
    current=predecessor(p,anchor,lineage,history);old=decode(old_profile);nxt=decode(new_profile);oh=decode(old_host);nh=decode(new_host)
    ext={'recoveryProtocol','parentRootReceiptSha256','parentActivationCompleteSha256','normalLineageSha256','normalPriorReleaseReceiptSha256','oldBaselineSeedSha256','bootstrapEvidenceSha256','coldEvidenceSha256','incidentEvidenceSha256','runtimeFenceEvidenceSha256','independentCodeManifestSha256','ancestorEvidenceSha256'}
    mutable=ext|{'hostProfileSha256'}
    require(sha(old_profile)==p['oldProfileSha256'] and sha(new_profile)==p['newProfileSha256'] and sha(manifest)==p['normalCodeManifestSha256'] and old['builderTreeSha']==nxt['builderTreeSha']==p['builderTreeSha'] and sha(evidence)==old['evidenceSha256']==nxt['evidenceSha256'] and set(old)-mutable==set(nxt)-mutable and all(old[k]==nxt[k] for k in old if k not in mutable),'checkpoint-profile-pins')
    require(nxt['recoveryProtocol']=='v5-checkpoint' and all(nxt[k]==p[k] for k in ('parentRootReceiptSha256','parentActivationCompleteSha256','normalLineageSha256','normalPriorReleaseReceiptSha256','oldBaselineSeedSha256','independentCodeManifestSha256','ancestorEvidenceSha256')) and set(nxt)&ext=={'recoveryProtocol','parentRootReceiptSha256','parentActivationCompleteSha256','normalLineageSha256','normalPriorReleaseReceiptSha256','oldBaselineSeedSha256','independentCodeManifestSha256','ancestorEvidenceSha256'} and sha(old_host)==old['hostProfileSha256'] and sha(new_host)==nxt['hostProfileSha256'],'checkpoint-profile-transition')
    allow={'initial','initialStage','initialStatus','initialExporterSha256'}
    require(set(oh)==set(nh) and all(oh[k]==nh[k] for k in oh if k not in allow) and oh['initial']==anchor['current'] and nh['initial']==current,'checkpoint-host-pins')
    if lineage['edges']:
        require(nh['initialStage']==lineage['lastStage'] and nh['initialStatus']=='NODE_SUCCESSOR_READMITTED_NO_RELEASE' and nh['initialExporterSha256']==lineage['lastExporterSha256'],'checkpoint-normal-host')
    else:require(old_host==new_host,'checkpoint-unchanged-host')
    require(seed==lineage['seedBaseline'] and sha(seed)==p['oldBaselineSeedSha256'] and sha(new_baseline)==p['newBaselineSha256'],'checkpoint-baseline-seed')
    b,policy=verify_enrollment(lineage['effectiveBaseline'],baseline_public,baseline_pin);nb,np=verify_enrollment(new_baseline,baseline_public,baseline_pin)
    require(nb=={**b,'profileSha256':p['newProfileSha256']} and policy.profile_sha==p['oldProfileSha256'] and np.profile_sha==p['newProfileSha256'] and (b['previousSourceSha'],b['previousVersion'])==(current['revision'],current['version']) and {k:sha(read_slot(k,policy)) for k in policy.slots}==b['baselineFileHashes'] and matches(HEX64,stable),'checkpoint-baseline-same-bytes')
    return sha(canonical({'protocol':ROOT_PROTOCOL,'physicalEvidenceSha256':stable,'oldProfileSha256':p['oldProfileSha256'],'newProfileSha256':p['newProfileSha256'],'normalCodeManifestSha256':p['normalCodeManifestSha256'],'newBaselineSha256':p['newBaselineSha256'],'ancestorEvidenceSha256':p['ancestorEvidenceSha256'],'normalLineageSha256':p['normalLineageSha256'],'independentCodeManifestSha256':p['independentCodeManifestSha256'],'releaseAuthority':False}))
