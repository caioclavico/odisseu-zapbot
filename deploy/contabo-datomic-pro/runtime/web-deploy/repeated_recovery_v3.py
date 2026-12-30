"""Offline no-release contract. Production adapters must independently verify
parent genesis archives and physical evidence. No fallback to V2 or release.
"""
import base64, os
from plan_contract import canonical,decode,fields,require,matches,sha,HEX64,HEX40,TICKET
from prior_restore_reconciliation_v2 import signed,physical_claim_digest,RECOVERY_FILES,PHASES
from lifecycle_v2 import covers,live_covers,_identity
from phase_journal import Journal

PROTOCOL='odisseu-contabo-failed-release-prior-recovery-v3'
ROOT_PROTOCOL=PROTOCOL+'-root'
ACK_PROTOCOL=PROTOCOL+'-activate'
COMPLETE_PROTOCOL=PROTOCOL+'-complete'
MAX_LINKS=8
REQUEST={'profileSha256','parentRootReceiptSha256','parentActivationCompleteSha256','failedReleaseTicket','failedReleaseSha256','failedSourceSha','planSha256','candidateProofSha256','recoveryEvidenceSha256','newEvidenceSha256','oldBaselineSha256','newBaselineSha256','oldBuilderTreeSha','newBuilderTreeSha','newProfileSha256','newCodeManifestSha256','reviewedSourceSha','releaseAuthority'}
APPROVAL=REQUEST|{'protocol','action','ticket','approvedAt','expiresAt'}
ROOT_FIELDS=(REQUEST-{'profileSha256','oldBaselineSha256','reviewedSourceSha'})|{'protocol','kind','ticket','claimedAt','approvalSha256','oldProfileSha256','physicalEvidenceSha256','current'}
ACK_FIELDS={'protocol','action','ticket','rootReceiptSha256','parentRootReceiptSha256','oldProfileSha256','newProfileSha256','newEvidenceSha256','newBaselineSha256','newCodeManifestSha256','approvedAt','expiresAt','releaseAuthority'}
COMPLETE_FIELDS={'protocol','kind','ticket','ackSha256','rootReceiptSha256','parentRootReceiptSha256','parentActivationCompleteSha256','oldProfileSha256','newProfileSha256','newBaselineSha256','newCodeManifestSha256','oldEpochArchiveSha256','claimedAt','releaseAuthority'}

def hashes(p):
    return all(matches(HEX64,p[k]) for k in p if k.endswith('Sha256')) and all(matches(HEX40,p[k]) for k in ('failedSourceSha','reviewedSourceSha','oldBuilderTreeSha','newBuilderTreeSha') if k in p)

def approval(raw,verify,now):
    p=signed(raw,PROTOCOL,verify)
    require(fields(p,APPROVAL) and hashes(p) and p['protocol']==PROTOCOL and p['action']=='reconcile-prior-restored' and p['releaseAuthority'] is False and matches(TICKET,p['ticket']) and matches(TICKET,p['failedReleaseTicket']) and p['ticket']!=p['failedReleaseTicket'] and p['profileSha256']!=p['newProfileSha256'] and all(type(x) is int for x in (now,p['approvedAt'],p['expiresAt'])) and p['approvedAt']<=now<p['expiresAt']<=p['approvedAt']+1800,'repeat-approval')
    return p

def recovery_digest(links):
    require(type(links) is list and 1<=len(links)<=MAX_LINKS and all(fields(x,set(RECOVERY_FILES)) and all(type(v) is bytes for v in x.values()) for x in links),'repeat-chain-shape')
    return sha(canonical([{k:sha(v) for k,v in x.items()} for x in links]))

def parent_matches(p,parent,old):
    # parent must originate from an independent authenticated archive verifier.
    require(fields(parent,{'profileSha256','rootReceiptSha256','activationCompleteSha256','current','depth'}) and type(parent['depth']) is int and 1<=parent['depth']<MAX_LINKS and parent['profileSha256']==p['profileSha256'] and parent['rootReceiptSha256']==p['parentRootReceiptSha256'] and parent['activationCompleteSha256']==p['parentActivationCompleteSha256'] and parent['current']==old,'repeat-parent-authority')
    _identity(old,current=True)

def evidence(p,failed,plan,candidate,links,live,parent):
    require(recovery_digest(links)==p['recoveryEvidenceSha256'],'repeat-chain-pin')
    old=plan['current'];parent_matches(p,parent,old)
    require(sha(canonical(failed))==p['failedReleaseSha256'] and sha(canonical(plan))==p['planSha256'] and failed['planSha256']==p['planSha256'] and failed['ticket']==p['failedReleaseTicket'] and failed['state']=='failed-preserved' and failed['phase']=='writer_drained' and [x['phase'] for x in failed['receipts']]==PHASES and all(matches(HEX64,x['sha256']) for x in failed['receipts']) and plan['profileSha256']==p['profileSha256'] and plan['operation']=='publish' and plan['changedRoles']==['node'] and plan['schemaChange'] is False and plan['announcement']['mode']=='none' and failed['sourceSha']==plan['sourceSha']==p['failedSourceSha'] and failed['version']==plan['version'] and plan['priorReleaseReceiptSha256'] is None,'repeat-exact-failure')
    require(candidate['stage']=='proved' and candidate['releaseAuthority'] is False and sha(canonical(candidate))==p['candidateProofSha256'] and all(candidate[k]==plan[k] for k in ('current','candidate','sourceSha','version','profileSha256','checkpoint')) and candidate['proofsSha256']==sha(canonical(plan['proofs'])),'repeat-exact-proofs')
    seen_claim={old['claimSha256']};seen_enroll={old['enrollmentSha256']};seen_stage=set();seen_export=set()
    checkpoint=plan['checkpoint'];last=None;top=None;schema=None
    for link in links:
        r={k:decode(v,65536) for k,v in link.items()}
        require(r['failed-active']==failed and r['failed-plan']==plan,'repeat-same-failure')
        i,a,d,t,n=(r[k] for k in ('intent','readmitted','release.complete','telemetry-complete','native-checkpoint'))
        require(i['status']=='PRIOR_0245_DRAIN_RECOVERY_INTENT_NO_RELEASE' and i['oldIdentity']==old and i['planSha256']==p['planSha256'] and i['oldClaimSha256']==old['claimSha256'] and i['failedReleaseSha256']==p['failedReleaseSha256'] and i['releaseAuthority'] is False,'repeat-intent')
        require(a['status']=='PRIOR_0245_SAME_HOLDERS_READMITTED_NO_RELEASE' and a['failedReleaseSha256']==p['failedReleaseSha256'] and a['oldClaimSha256']==old['claimSha256'] and a['newClaimSha256'] not in seen_claim and a['enrollmentSha256'] not in seen_enroll and a['stage'] not in seen_stage and a['stage'].startswith('release-') and matches(HEX64,a['stage'][8:]) and a['topologySha256']==old['topologySha256'] and a['releaseAuthority'] is False and a['checkpoint']==n['checkpoint'] and n['releaseAuthority'] is False and covers(a['checkpoint'],checkpoint) and matches(HEX64,n['receiptSha256']),'repeat-readmission')
        new={**old,'claimSha256':a['newClaimSha256'],'enrollmentSha256':a['enrollmentSha256']};_identity(new,current=True)
        c1,c2=r['old-claim'],r['new-claim']
        require(c1['status']==c2['status']=='CLAIMED_NO_AUTHORITY' and c1['sha256']==old['claimSha256'] and c2['sha256']==new['claimSha256'] and physical_claim_digest(c1['claim'])==c1['sha256'] and physical_claim_digest(c2['claim'])==c2['sha256'] and set(c1['claim'])==set(c2['claim']) and all(c1['claim'][k]==c2['claim'][k] for k in c1['claim'] if k not in ('instance_id','lease_id')) and sha(canonical(r['old-topology']))==old['topologySha256'] and (last is None or (c1==last and r['old-topology']==top)),'repeat-same-holders')
        top=r['old-topology'];last=c2
        require(d['status']=='PRIOR_0245_WHATSAPP_READY_NO_CANDIDATE' and d['failedReleaseSha256']==p['failedReleaseSha256'] and d['enrollmentSha256']==new['enrollmentSha256'] and d['releaseAuthority'] is False and matches(HEX64,d['releaseLogSha256']) and matches(HEX64,d['freshProofSha256']),'repeat-prior-ready')
        require(t['status']=='PRIOR_0245_TELEMETRY_RECOVERED' and t['failedReleaseSha256']==p['failedReleaseSha256'] and t['timerActive'] is True and t['releaseAuthority'] is False and t['new']=={'enrollmentSha256':new['enrollmentSha256'],'claimSha256':new['claimSha256'],'topologySha256':new['topologySha256'],'node':top['roles']['node']['id'],'nodeImage':new['images']['node']} and matches(HEX64,t['exporterSha256']) and t['exporterSha256'] not in seen_export and matches(HEX64,t['schemaSha256']) and (schema is None or schema==t['schemaSha256']),'repeat-telemetry')
        schema=t['schemaSha256'];seen_export.add(t['exporterSha256']);seen_claim.add(new['claimSha256']);seen_enroll.add(new['enrollmentSha256']);seen_stage.add(a['stage']);old=new;checkpoint=a['checkpoint']
    require(live['identity']==old and live['node']==top['roles']['node']['id'] and live['ready'] is True and live['writerOpen'] is True and live['sourceRetired'] is True and live['nativeLive']['kind']=='signed-witness' and live_covers(live,checkpoint),'repeat-current-live')
    return old

def stage(journal,approval_raw,verify_site,read_evidence,verify_parent,verify_physical,verify_new,clock,sign_root,verify_root):
    require(type(journal) is Journal,'repeat-journal')
    p=approval(approval_raw,verify_site,clock())
    with journal.lock() as j:
        require(not any(j.path.glob('repeat-reconcile-*-intent.json')) and not any(j.path.glob('prior-reconcile-*-intent.json')) and not any(j.path.glob('normal-reconcile-*-intent.json')),'repeat-fork')
        failed=j._checked('active.json');candidate=j._checked('candidate-pipeline-active.json')
        require(not os.path.lexists(j.path/(p['failedReleaseTicket']+'-complete.json')) and matches(TICKET,candidate['proofTicket']) and matches(TICKET,candidate['prepareTicket']) and j._checked('candidate-proved-'+candidate['proofTicket']+'.json')==candidate and not any(os.path.lexists(j.path/('candidate-consumed-'+t+'.json')) for t in (candidate['prepareTicket'],candidate['proofTicket'])),'repeat-candidate-preserved')
        claim=j._checked(p['failedReleaseTicket']+'.json')
        require(claim['ticket']==failed['ticket'] and claim['planSha256']==failed['planSha256'] and claim['claimedAt']==failed['claimedAt'] and claim['sourceSha']==failed['sourceSha'] and claim['phase']=='claimed' and claim['receipts']==[],'repeat-claim')
        plan,links,live=read_evidence();parent=verify_parent(p)
        new=evidence(p,failed,plan,candidate,links,live,parent)
        stable=verify_physical(p,failed,plan,candidate,links,live)
        require(matches(HEX64,stable) and verify_new(p,new,stable)==p['newEvidenceSha256'],'repeat-independent-proof')
        now=clock();require(p['approvedAt']<=now<p['expiresAt'],'repeat-expired')
        name='repeat-reconcile-'+p['ticket']
        j._write(name+'-intent.json',{'approval':p,'approvalEnvelope':approval_raw.decode('ascii'),'approvalSha256':sha(approval_raw),'claimedAt':now,'physicalEvidenceSha256':stable,'releaseAuthority':False},exclusive=True)
        pl,again,ll=read_evidence()
        require(j._checked('active.json')==failed and j._checked('candidate-pipeline-active.json')==candidate and pl==plan and again==links and verify_parent(p)==parent and evidence(p,failed,pl,candidate,again,ll,parent)==new and verify_physical(p,failed,pl,candidate,again,ll)==stable and verify_new(p,new,stable)==p['newEvidenceSha256'],'repeat-drift')
        receipt={k:p[k] for k in ROOT_FIELDS & REQUEST}
        receipt.update(protocol=ROOT_PROTOCOL,kind='root-failed-release-prior-restored-no-release-v3',ticket=p['ticket'],claimedAt=now,approvalSha256=sha(approval_raw),oldProfileSha256=p['profileSha256'],physicalEvidenceSha256=stable,current=new)
        payload=canonical(receipt);env=canonical({'payload':payload.decode('ascii'),'signature':base64.b64encode(sign_root(ROOT_PROTOCOL.encode()+b'\n'+payload)).decode('ascii')})
        require(signed(env,ROOT_PROTOCOL,verify_root)==receipt,'repeat-root-signature')
        j._write(name+'-terminal.json',{'receipt':receipt,'envelope':env.decode('ascii'),'envelopeSha256':sha(env)},exclusive=True)
        return env

def verify_activation_ack(raw,verify_site,root_raw,verify_root,approval_raw,now,new_baseline,new_manifest):
    r=signed(root_raw,ROOT_PROTOCOL,verify_root);p=approval(approval_raw,verify_site,r['claimedAt']);a=signed(raw,ACK_PROTOCOL,verify_site)
    require(fields(r,ROOT_FIELDS) and hashes(r) and all(r[k]==p[k] for k in ROOT_FIELDS&REQUEST) and r['protocol']==ROOT_PROTOCOL and r['kind']=='root-failed-release-prior-restored-no-release-v3' and r['oldProfileSha256']==p['profileSha256'] and r['ticket']==p['ticket'] and r['approvalSha256']==sha(approval_raw),'repeat-root-pins')
    _identity(r['current'],current=True)
    require(fields(a,ACK_FIELDS) and hashes(a) and a['protocol']==ACK_PROTOCOL and a['action']=='activate-recovered-profile' and a['releaseAuthority'] is False and a['ticket']==r['ticket'] and a['rootReceiptSha256']==sha(root_raw) and all(a[k]==r[k] for k in ('parentRootReceiptSha256','oldProfileSha256','newProfileSha256','newEvidenceSha256','newBaselineSha256','newCodeManifestSha256')) and a['newBaselineSha256']==sha(new_baseline) and a['newCodeManifestSha256']==sha(new_manifest) and all(type(x) is int for x in (now,a['approvedAt'],a['expiresAt'])) and r['claimedAt']<=a['approvedAt']<=now<a['expiresAt']<=a['approvedAt']+1800,'repeat-ack')
    return a

def verify_completion(raw,verify_root,ack_raw,verify_site,root_raw,approval_raw,new_baseline,new_manifest):
    c=signed(raw,COMPLETE_PROTOCOL,verify_root);a=verify_activation_ack(ack_raw,verify_site,root_raw,verify_root,approval_raw,c['claimedAt'],new_baseline,new_manifest);r=signed(root_raw,ROOT_PROTOCOL,verify_root)
    require(fields(c,COMPLETE_FIELDS) and hashes(c) and c['protocol']==COMPLETE_PROTOCOL and c['kind']=='root-prior-recovery-activated-no-release-v3' and c['releaseAuthority'] is False and c['ackSha256']==sha(ack_raw) and c['rootReceiptSha256']==sha(root_raw) and all(c[k]==r[k] for k in ('ticket','parentRootReceiptSha256','parentActivationCompleteSha256','oldProfileSha256','newProfileSha256','newBaselineSha256','newCodeManifestSha256')),'repeat-completion')
    return c

def cancel_unclaimed(journal,raw,verify_site,observe,verify_parent,markers,root_key,clock):
    """No-claim proof after expiry, admits an immutable prefix only. A fresh
    current chain is mandatory if another physical recovery occurred."""
    from machine_v2 import envelope
    p=signed(raw,PROTOCOL,verify_site);p=approval(raw,verify_site,p['approvedAt'])
    require(type(journal) is Journal and clock()>=p['expiresAt'],'repeat-cancel-not-expired')
    expected={'reconciliation-intent':False,'reconciliation-terminal':False,'stage-directory':False,'root-receipt':False,'activation-intent':False,'activation-complete':False}
    with journal.lock() as j:
        f=j._checked('active.json');c=j._checked('candidate-pipeline-active.json')
        def no_claim():
            return markers(p['ticket'])==expected and not any(os.path.lexists(j.path/('repeat-reconcile-'+p['ticket']+suffix)) for suffix in ('-intent.json','-terminal.json'))
        require(no_claim(),'repeat-cancel-durable-claim')
        plan,links,live,stable=observe();parent=verify_parent(p);digest=recovery_digest(links)
        require(sum(recovery_digest(links[:n])==p['recoveryEvidenceSha256'] for n in range(1,len(links)+1))==1 and matches(HEX64,stable),'repeat-cancel-prefix')
        evidence({**p,'recoveryEvidenceSha256':digest},f,plan,c,links,live,parent)
        pl,again,ll,ss=observe();observed=clock()
        require(pl==plan and again==links and ss==stable and verify_parent(p)==parent and evidence({**p,'recoveryEvidenceSha256':digest},f,pl,c,again,ll,parent)==live['identity'] and observed>=p['expiresAt'] and no_claim() and j._checked('active.json')==f and j._checked('candidate-pipeline-active.json')==c,'repeat-cancel-drift')
        proof=sha(canonical({'approvalSha256':sha(raw),'ticket':p['ticket'],'markers':expected,'parent':parent,'originalRecoveryEvidenceSha256':p['recoveryEvidenceSha256'],'currentRecoveryEvidenceSha256':digest,'physicalEvidenceSha256':stable,'observedAt':observed,'releaseAuthority':False}))
        data={k:p[k] for k in ('ticket','profileSha256','parentRootReceiptSha256','parentActivationCompleteSha256','failedReleaseSha256','failedSourceSha','planSha256','recoveryEvidenceSha256','releaseAuthority')}
        data.update(kind='root-prior-recovery-unclaimed-v3',approvalSha256=sha(raw),noClaimEvidenceSha256=proof,observedAt=observed)
        return envelope('release/prior-recovery-v3-cancel-unclaimed',data,root_key,clock())

def reenrollment_evidence(p,new,stable,old_profile,new_profile,old_host,new_host,old_baseline,new_baseline,new_manifest,links,baseline_public,baseline_pin,verify_reviewed,read_slot):
    from github_node_pack_v2 import verify_enrollment
    old=decode(old_profile);nxt=decode(new_profile);base={'protocol','capabilities','slots','fixtureSha256','evidenceSha256','hostProfileSha256','priorLegacyReceiptSha256','siteSPKI','siteKeySha256','workflowSha256','builderTreeSha','priorRestoreEvidenceSha256'}
    ext={'recoveryProtocol','parentRootReceiptSha256','parentActivationCompleteSha256'}
    v4ext={'normalLineageSha256','normalPriorReleaseReceiptSha256','oldBaselineSeedSha256'};bootext={'bootstrapEvidenceSha256','independentCodeManifestSha256'}
    require(set(old) in (base,base|ext,base|ext|v4ext,base|ext|bootext,base|ext|bootext|{'coldEvidenceSha256'},base|ext|v4ext|{'independentCodeManifestSha256','ancestorEvidenceSha256'},base|ext|{'normalLineageSha256','normalPriorReleaseReceiptSha256','independentCodeManifestSha256','incidentEvidenceSha256'},base|ext|{'normalLineageSha256','normalPriorReleaseReceiptSha256','independentCodeManifestSha256','runtimeFenceEvidenceSha256'},base|ext|{'normalLineageSha256','normalPriorReleaseReceiptSha256','independentCodeManifestSha256'}) and fields(nxt,base|ext) and nxt['recoveryProtocol']=='v3' and old['protocol']==nxt['protocol']=='odisseu-contabo-local-node-service-v2' and old['capabilities']==nxt['capabilities']==['node'] and sha(old_profile)==p['profileSha256'] and sha(new_profile)==p['newProfileSha256'] and nxt['priorRestoreEvidenceSha256']==p['recoveryEvidenceSha256']==recovery_digest(links) and all(nxt[k]==p[k] for k in ('parentRootReceiptSha256','parentActivationCompleteSha256')) and old['builderTreeSha']==p['oldBuilderTreeSha'] and nxt['builderTreeSha']==p['newBuilderTreeSha'] and all(old[k]==nxt[k] for k in base-{'evidenceSha256','hostProfileSha256','workflowSha256','builderTreeSha','priorRestoreEvidenceSha256'}) and sha(old_host)==old['hostProfileSha256'] and sha(new_host)==nxt['hostProfileSha256'] and sha(new_manifest)==p['newCodeManifestSha256'],'repeat-profile-pins')
    before=decode(old_host);after=decode(new_host);last={k:decode(b) for k,b in links[-1].items()};allow={'initial','initialStage','initialStatus','initialExporterSha256'}
    require(set(before)==set(after) and all(before[k]==after[k] for k in before if k not in allow) and before['initial']==decode(links[0]['intent'])['oldIdentity'] and after['initial']==new and all(before['initial'][k]==new[k] for k in ('revision','version','images','schemaSha256','topologySha256')) and before['initial']['claimSha256']!=new['claimSha256'] and before['initial']['enrollmentSha256']!=new['enrollmentSha256'] and after['initialStatus']=='NODE_SUCCESSOR_READMITTED_NO_RELEASE' and after['initialStage']==last['readmitted']['stage'] and after['initialExporterSha256']==last['telemetry-complete']['exporterSha256']!=before['initialExporterSha256'],'repeat-host-pins')
    require(sha(old_baseline)==p['oldBaselineSha256'] and sha(new_baseline)==p['newBaselineSha256'],'repeat-baseline-pins')
    b,policy=verify_enrollment(old_baseline,baseline_public,baseline_pin);nb,np=verify_enrollment(new_baseline,baseline_public,baseline_pin)
    require(nb=={**b,'profileSha256':p['newProfileSha256']} and policy.profile_sha==p['profileSha256'] and np.profile_sha==p['newProfileSha256'] and b['previousSourceSha']==new['revision'] and b['previousVersion']==new['version'] and b['slots']==old['slots'] and b['fixtureSha256']==old['fixtureSha256'] and {k:sha(read_slot(k,policy)) for k in policy.slots}==b['baselineFileHashes'],'repeat-baseline-same-bytes')
    require(verify_reviewed(p,nxt,new_manifest) is True and matches(HEX64,stable),'repeat-reviewed-source')
    return sha(canonical({'protocol':ROOT_PROTOCOL,'reviewedSourceSha':p['reviewedSourceSha'],'physicalEvidenceSha256':stable,'oldProfileSha256':sha(old_profile),'newProfileSha256':sha(new_profile),'newHostProfileSha256':sha(new_host),'newBaselineSha256':sha(new_baseline),'newCodeManifestSha256':sha(new_manifest),'priorRestoreEvidenceSha256':p['recoveryEvidenceSha256'],'parentRootReceiptSha256':p['parentRootReceiptSha256'],'parentActivationCompleteSha256':p['parentActivationCompleteSha256'],'releaseAuthority':False}))
