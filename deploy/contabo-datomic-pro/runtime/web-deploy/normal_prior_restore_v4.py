'''Explicit V4 repeated prior recovery after one or more successful normal
V2 releases. V3 remains unchanged and cannot be used for this lineage.'''
import base64,os
from plan_contract import canonical,decode,fields,require,matches,sha,HEX64,HEX40,TICKET
from prior_restore_reconciliation_v2 import signed
from lifecycle_v2 import _identity
from phase_journal import Journal
import repeated_recovery_v3 as v3
PROTOCOL='odisseu-contabo-failed-release-prior-recovery-v4'
ROOT_PROTOCOL=PROTOCOL+'-root';ACK_PROTOCOL=PROTOCOL+'-activate';COMPLETE_PROTOCOL=PROTOCOL+'-complete'
NORMAL_FIELDS={'normalLineageSha256','normalPriorReleaseReceiptSha256'}
REQUEST=v3.REQUEST|NORMAL_FIELDS|{'oldBaselineSeedSha256','normalPriorIdentity'}
APPROVAL=REQUEST|{'protocol','action','ticket','approvedAt','expiresAt'}
ROOT_FIELDS=v3.ROOT_FIELDS|NORMAL_FIELDS|{'oldBaselineSeedSha256','normalPriorIdentity','oldBaselineSha256'}
ACK_FIELDS=v3.ACK_FIELDS|NORMAL_FIELDS
COMPLETE_FIELDS=v3.COMPLETE_FIELDS|NORMAL_FIELDS
hashes=v3.hashes
recovery_digest=v3.recovery_digest

def predecessor(p,anchor,lineage):
    require(type(lineage) is dict and lineage['edges'] and lineage['normalLineageSha256']==p['normalLineageSha256']==sha(canonical(lineage['edges'])) and lineage['normalPriorReleaseReceiptSha256']==p['normalPriorReleaseReceiptSha256'] and lineage['current']==p['normalPriorIdentity'] and sha(lineage['seedBaseline'])==p['oldBaselineSeedSha256'] and sha(lineage['effectiveBaseline'])==p['oldBaselineSha256'],'v4-normal-lineage-pin')
    require(anchor['profileSha256']==p['profileSha256'] and anchor['rootReceiptSha256']==p['parentRootReceiptSha256'] and anchor['activationCompleteSha256']==p['parentActivationCompleteSha256'] and lineage['edges'][0]['priorIdentity']==anchor['current'] and lineage['edges'][0]['previousReceiptSha256']==anchor['rootReceiptSha256'] and lineage['edges'][-1]['current']==lineage['current'],'v4-anchor-pin')
    return {**anchor,'current':lineage['current']}

def evidence(p,failed,plan,candidate,links,live,anchor,lineage):
    return v3.evidence(p,failed,plan,candidate,links,live,predecessor(p,anchor,lineage))

def approval(raw,verify,now):
    p=signed(raw,PROTOCOL,verify)
    require(fields(p,APPROVAL) and hashes(p) and p['protocol']==PROTOCOL and p['action']=='reconcile-prior-restored' and p['releaseAuthority'] is False and matches(TICKET,p['ticket']) and matches(TICKET,p['failedReleaseTicket']) and p['ticket']!=p['failedReleaseTicket'] and p['profileSha256']!=p['newProfileSha256'] and all(type(x) is int for x in (now,p['approvedAt'],p['expiresAt'])) and p['approvedAt']<=now<p['expiresAt']<=p['approvedAt']+1800,'repeat-approval')
    _identity(p['normalPriorIdentity'],current=True)
    return p


def stage(journal,approval_raw,verify_site,read_evidence,verify_parent,verify_lineage,verify_physical,verify_new,clock,sign_root,verify_root):
    require(type(journal) is Journal,'repeat-journal')
    p=approval(approval_raw,verify_site,clock())
    with journal.lock() as j:
        require(not any(j.path.glob('normal-reconcile-*-intent.json')) and not any(j.path.glob('prior-reconcile-*-intent.json')) and not any(j.path.glob('repeat-reconcile-*-intent.json')),'repeat-fork')
        failed=j._checked('active.json');candidate=j._checked('candidate-pipeline-active.json')
        require(not os.path.lexists(j.path/(p['failedReleaseTicket']+'-complete.json')) and matches(TICKET,candidate['proofTicket']) and matches(TICKET,candidate['prepareTicket']) and j._checked('candidate-proved-'+candidate['proofTicket']+'.json')==candidate and not any(os.path.lexists(j.path/('candidate-consumed-'+t+'.json')) for t in (candidate['prepareTicket'],candidate['proofTicket'])),'repeat-candidate-preserved')
        claim=j._checked(p['failedReleaseTicket']+'.json')
        require(claim['ticket']==failed['ticket'] and claim['planSha256']==failed['planSha256'] and claim['claimedAt']==failed['claimedAt'] and claim['sourceSha']==failed['sourceSha'] and claim['phase']=='claimed' and claim['receipts']==[],'repeat-claim')
        plan,links,live=read_evidence();parent=verify_parent(p);lineage=verify_lineage(p,parent)
        new=evidence(p,failed,plan,candidate,links,live,parent,lineage)
        stable=verify_physical(p,failed,plan,candidate,links,live)
        require(matches(HEX64,stable) and verify_new(p,new,stable)==p['newEvidenceSha256'],'repeat-independent-proof')
        now=clock();require(p['approvedAt']<=now<p['expiresAt'],'repeat-expired')
        name='normal-reconcile-'+p['ticket']
        j._write(name+'-intent.json',{'approval':p,'approvalEnvelope':approval_raw.decode('ascii'),'approvalSha256':sha(approval_raw),'claimedAt':now,'physicalEvidenceSha256':stable,'releaseAuthority':False},exclusive=True)
        pl,again,ll=read_evidence()
        require(j._checked('active.json')==failed and j._checked('candidate-pipeline-active.json')==candidate and pl==plan and again==links and verify_parent(p)==parent and verify_lineage(p,parent)==lineage and evidence(p,failed,pl,candidate,again,ll,parent,lineage)==new and verify_physical(p,failed,pl,candidate,again,ll)==stable and verify_new(p,new,stable)==p['newEvidenceSha256'],'repeat-drift')
        receipt={k:p[k] for k in ROOT_FIELDS & REQUEST}
        receipt.update(protocol=ROOT_PROTOCOL,kind='root-failed-release-prior-restored-no-release-v4',ticket=p['ticket'],claimedAt=now,approvalSha256=sha(approval_raw),oldProfileSha256=p['profileSha256'],physicalEvidenceSha256=stable,current=new)
        payload=canonical(receipt);env=canonical({'payload':payload.decode('ascii'),'signature':base64.b64encode(sign_root(ROOT_PROTOCOL.encode()+b'\n'+payload)).decode('ascii')})
        require(signed(env,ROOT_PROTOCOL,verify_root)==receipt,'repeat-root-signature')
        j._write(name+'-terminal.json',{'receipt':receipt,'envelope':env.decode('ascii'),'envelopeSha256':sha(env)},exclusive=True)
        return env


def verify_activation_ack(raw,verify_site,root_raw,verify_root,approval_raw,now,new_baseline,new_manifest):
    r=signed(root_raw,ROOT_PROTOCOL,verify_root);p=approval(approval_raw,verify_site,r['claimedAt']);a=signed(raw,ACK_PROTOCOL,verify_site)
    require(fields(r,ROOT_FIELDS) and hashes(r) and all(r[k]==p[k] for k in ROOT_FIELDS&REQUEST) and r['protocol']==ROOT_PROTOCOL and r['kind']=='root-failed-release-prior-restored-no-release-v4' and r['oldProfileSha256']==p['profileSha256'] and r['ticket']==p['ticket'] and r['approvalSha256']==sha(approval_raw),'repeat-root-pins')
    _identity(r['current'],current=True)
    require(fields(a,ACK_FIELDS) and hashes(a) and a['protocol']==ACK_PROTOCOL and a['action']=='activate-recovered-profile' and a['releaseAuthority'] is False and a['ticket']==r['ticket'] and a['rootReceiptSha256']==sha(root_raw) and all(a[k]==r[k] for k in ('parentRootReceiptSha256','oldProfileSha256','newProfileSha256','newEvidenceSha256','newBaselineSha256','newCodeManifestSha256')) and all(a[k]==r[k] for k in NORMAL_FIELDS) and a['newBaselineSha256']==sha(new_baseline) and a['newCodeManifestSha256']==sha(new_manifest) and all(type(x) is int for x in (now,a['approvedAt'],a['expiresAt'])) and r['claimedAt']<=a['approvedAt']<=now<a['expiresAt']<=a['approvedAt']+1800,'repeat-ack')
    return a

def verify_completion(raw,verify_root,ack_raw,verify_site,root_raw,approval_raw,new_baseline,new_manifest):
    c=signed(raw,COMPLETE_PROTOCOL,verify_root);a=verify_activation_ack(ack_raw,verify_site,root_raw,verify_root,approval_raw,c['claimedAt'],new_baseline,new_manifest);r=signed(root_raw,ROOT_PROTOCOL,verify_root)
    require(fields(c,COMPLETE_FIELDS) and hashes(c) and c['protocol']==COMPLETE_PROTOCOL and c['kind']=='root-prior-recovery-activated-no-release-v4' and c['releaseAuthority'] is False and c['ackSha256']==sha(ack_raw) and c['rootReceiptSha256']==sha(root_raw) and all(c[k]==r[k] for k in NORMAL_FIELDS) and all(c[k]==r[k] for k in ('ticket','parentRootReceiptSha256','parentActivationCompleteSha256','oldProfileSha256','newProfileSha256','newBaselineSha256','newCodeManifestSha256')),'repeat-completion')
    return c


def reenrollment_evidence(p,new,stable,anchor,lineage,old_profile,new_profile,old_host,new_host,old_baseline_seed,new_baseline,new_manifest,links,baseline_public,baseline_pin,verify_reviewed,read_slot):
    from github_node_pack_v2 import verify_enrollment
    predecessor(p,anchor,lineage)
    old=decode(old_profile);nxt=decode(new_profile)
    core={'protocol','capabilities','slots','fixtureSha256','evidenceSha256','hostProfileSha256','priorLegacyReceiptSha256','siteSPKI','siteKeySha256','workflowSha256','builderTreeSha','priorRestoreEvidenceSha256','recoveryProtocol','parentRootReceiptSha256','parentActivationCompleteSha256'}
    ext=NORMAL_FIELDS|{'oldBaselineSeedSha256'}
    # V2 anchor lacks recoveryProtocol and parent fields; V3/V4 recovered
    # profiles have them. Preserve invariant base metadata.
    minimal=core-{'recoveryProtocol','parentRootReceiptSha256','parentActivationCompleteSha256'}
    require(set(old) in (minimal,core,core|ext,core|{'bootstrapEvidenceSha256','independentCodeManifestSha256'},core|{'bootstrapEvidenceSha256','coldEvidenceSha256','independentCodeManifestSha256'},core|ext|{'independentCodeManifestSha256','ancestorEvidenceSha256'},core|{'normalLineageSha256','normalPriorReleaseReceiptSha256','independentCodeManifestSha256','incidentEvidenceSha256'},core|{'normalLineageSha256','normalPriorReleaseReceiptSha256','independentCodeManifestSha256','runtimeFenceEvidenceSha256'},core|{'normalLineageSha256','normalPriorReleaseReceiptSha256','independentCodeManifestSha256'}) and fields(nxt,core|ext) and nxt['recoveryProtocol']=='v4' and old['protocol']==nxt['protocol']=='odisseu-contabo-local-node-service-v2' and old['capabilities']==nxt['capabilities']==['node'] and sha(old_profile)==p['profileSha256'] and sha(new_profile)==p['newProfileSha256'] and nxt['priorRestoreEvidenceSha256']==p['recoveryEvidenceSha256']==recovery_digest(links) and all(nxt[k]==p[k] for k in NORMAL_FIELDS|{'parentRootReceiptSha256','parentActivationCompleteSha256','oldBaselineSeedSha256'}) and old['builderTreeSha']==p['oldBuilderTreeSha'] and nxt['builderTreeSha']==p['newBuilderTreeSha'] and all(old[k]==nxt[k] for k in minimal-{'evidenceSha256','hostProfileSha256','workflowSha256','builderTreeSha','priorRestoreEvidenceSha256'}) and sha(old_host)==old['hostProfileSha256'] and sha(new_host)==nxt['hostProfileSha256'] and sha(new_manifest)==p['newCodeManifestSha256'],'v4-profile-pins')
    before=decode(old_host);after=decode(new_host);last={k:decode(b) for k,b in links[-1].items()};allow={'initial','initialStage','initialStatus','initialExporterSha256'}
    require(set(before)==set(after) and all(before[k]==after[k] for k in before if k not in allow) and before['initial']==anchor['current'] and decode(links[0]['intent'])['oldIdentity']==lineage['current'] and after['initial']==new and all(lineage['current'][k]==new[k] for k in ('revision','version','images','schemaSha256','topologySha256')) and lineage['current']['claimSha256']!=new['claimSha256'] and lineage['current']['enrollmentSha256']!=new['enrollmentSha256'] and after['initialStatus']=='NODE_SUCCESSOR_READMITTED_NO_RELEASE' and after['initialStage']==last['readmitted']['stage'] and after['initialExporterSha256']==last['telemetry-complete']['exporterSha256']!=lineage['lastExporterSha256'],'v4-host-pins')
    require(old_baseline_seed==lineage['seedBaseline'] and sha(old_baseline_seed)==p['oldBaselineSeedSha256'] and sha(lineage['effectiveBaseline'])==p['oldBaselineSha256'] and sha(new_baseline)==p['newBaselineSha256'],'v4-baseline-pins')
    b,policy=verify_enrollment(lineage['effectiveBaseline'],baseline_public,baseline_pin);nb,np=verify_enrollment(new_baseline,baseline_public,baseline_pin)
    require(nb=={**b,'profileSha256':p['newProfileSha256']} and policy.profile_sha==p['profileSha256'] and np.profile_sha==p['newProfileSha256'] and b['previousSourceSha']==new['revision'] and b['previousVersion']==new['version'] and b['slots']==old['slots'] and b['fixtureSha256']==old['fixtureSha256'] and {k:sha(read_slot(k,policy)) for k in policy.slots}==b['baselineFileHashes'],'v4-baseline-same-bytes')
    require(verify_reviewed(p,nxt,new_manifest) is True and matches(HEX64,stable),'v4-reviewed-source')
    return sha(canonical({'protocol':ROOT_PROTOCOL,'reviewedSourceSha':p['reviewedSourceSha'],'physicalEvidenceSha256':stable,'oldProfileSha256':sha(old_profile),'newProfileSha256':sha(new_profile),'newHostProfileSha256':sha(new_host),'newBaselineSha256':sha(new_baseline),'newCodeManifestSha256':sha(new_manifest),'priorRestoreEvidenceSha256':p['recoveryEvidenceSha256'],'parentRootReceiptSha256':p['parentRootReceiptSha256'],'parentActivationCompleteSha256':p['parentActivationCompleteSha256'],'normalLineageSha256':p['normalLineageSha256'],'normalPriorReleaseReceiptSha256':p['normalPriorReleaseReceiptSha256'],'oldBaselineSeedSha256':p['oldBaselineSeedSha256'],'releaseAuthority':False}))
