"""No-release evidence contract for the narrow failed-drain prior restore.

Not installed or wired to an executor. A separately admitted root adapter
must verify the filesystem/physical observations and Site must authenticate
the owner and sign the exact plan. This module NEVER clears active.json,
consumes a candidate, creates a success receipt or starts any service.
"""
import base64,os
from pathlib import Path
from plan_contract import canonical,decode,fields,require,matches,sha,HEX64,HEX40,TICKET
from lifecycle_v2 import covers,live_covers,_identity
from phase_journal import Journal

PROTOCOL='odisseu-contabo-failed-release-prior-recovery-v2'
ROOT_PROTOCOL=PROTOCOL+'-root'
RECOVERY_FILES=('failed-active','failed-plan','intent','readmitted','release.complete','telemetry-complete','native-checkpoint','old-topology','old-claim','new-claim')
SECOND_PREFIX='second/'
SECOND_FILES=tuple(SECOND_PREFIX+x for x in RECOVERY_FILES)
PHASES=['preflight','backup_verified']

def recovery_shape(raw):
    return set(raw) in (set(RECOVERY_FILES),set(RECOVERY_FILES)|set(SECOND_FILES)) and all(type(x) is bytes for x in raw.values())

def latest_recovery(raw):
    require(recovery_shape(raw),'prior-reconcile-evidence-files')
    prefix=SECOND_PREFIX if SECOND_PREFIX+'readmitted' in raw else ''
    return {k:decode(raw[prefix+k],65536) for k in RECOVERY_FILES}

APPROVAL_FIELDS={'protocol','action','ticket','profileSha256','failedReleaseTicket','failedReleaseSha256','planSha256',
 'candidateProofSha256','priorReleaseReceiptSha256','recoveryEvidenceSha256','newEvidenceSha256','oldBaselineSha256',
 'newProfileSha256','newCodeManifestSha256','newBaselineSha256','oldBuilderTreeSha','newBuilderTreeSha','reviewedSourceSha','approvedAt','expiresAt','releaseAuthority'}

def signed(raw,domain,verify):
    env=decode(raw,131072)
    require(fields(env,{'payload','signature'}) and all(type(x) is str for x in env.values()),'prior-reconcile-envelope')
    payload=env['payload'].encode('ascii');sig=base64.b64decode(env['signature'],validate=True)
    require(len(sig)==64 and base64.b64encode(sig).decode('ascii')==env['signature'] and verify(domain.encode()+b'\n'+payload,sig) is True,'prior-reconcile-signature')
    return decode(payload,65536)

def approval(raw,verify,now):
    p=signed(raw,PROTOCOL,verify)
    require(fields(p,APPROVAL_FIELDS) and p['protocol']==PROTOCOL and p['action']=='reconcile-prior-restored'
        and p['releaseAuthority'] is False and matches(TICKET,p['ticket']) and matches(TICKET,p['failedReleaseTicket'])
        and p['ticket']!=p['failedReleaseTicket'] and all(matches(HEX64,p[k]) for k in p if k.endswith('Sha256'))
        and all(matches(HEX40,p[k]) for k in ('reviewedSourceSha','oldBuilderTreeSha','newBuilderTreeSha')) and p['profileSha256']!=p['newProfileSha256']
        and type(now) is int and type(p['approvedAt']) is int and type(p['expiresAt']) is int
        and p['approvedAt']<=now<p['expiresAt']<=p['approvedAt']+1800,'prior-reconcile-approval')
    return p

def physical_claim_digest(claim):
    # The physical first-holder receipt hashes the canonical ASCII JSON
    # record INCLUDING its required terminating LF. The release-plan JSON
    # canonicalization intentionally excludes LF. These are distinct domains.
    return sha(canonical(claim)+b'\n')


def evidence(p,failed,plan,candidate,raw,live):
    """Validate exact evidence already read securely by independent root adapter."""
    require(recovery_shape(raw),'prior-reconcile-evidence-files')
    require(sha(canonical({k:sha(v) for k,v in raw.items()}))==p['recoveryEvidenceSha256'],'prior-reconcile-evidence-pin')
    r={k:decode(v,65536) for k,v in raw.items()}
    require(r['failed-active']==failed and r['failed-plan']==plan
        and sha(canonical(failed))==p['failedReleaseSha256'] and sha(canonical(plan))==p['planSha256']
        and failed['planSha256']==p['planSha256'] and failed['ticket']==p['failedReleaseTicket']
        and failed['state']=='failed-preserved' and failed['phase']=='writer_drained'
        and [x['phase'] for x in failed['receipts']]==PHASES
        and all(matches(HEX64,x['sha256']) for x in failed['receipts'])
        and plan['profileSha256']==p['profileSha256'] and plan['operation']=='publish' and plan['changedRoles']==['node']
        and plan['schemaChange'] is False and plan['announcement']['mode']=='none'
        and failed['sourceSha']==plan['sourceSha'] and failed['version']==plan['version'],'prior-reconcile-exact-failure')
    require(candidate['stage']=='proved' and candidate['releaseAuthority'] is False
        and sha(canonical(candidate))==p['candidateProofSha256']
        and all(candidate[k]==plan[k] for k in ('current','candidate','sourceSha','version','profileSha256','checkpoint'))
        and candidate['proofsSha256']==sha(canonical(plan['proofs'])),'prior-reconcile-exact-proofs')
    i=r['intent'];old=plan['current'];_identity(old,current=True)
    a=r['readmitted'];d=r['release.complete'];t=r['telemetry-complete'];n=r['native-checkpoint']
    require(i['status']=='PRIOR_0245_DRAIN_RECOVERY_INTENT_NO_RELEASE' and i['oldIdentity']==old
        and i['planSha256']==p['planSha256'] and i['oldClaimSha256']==old['claimSha256']
        and i['failedReleaseSha256']==p['failedReleaseSha256'] and i['releaseAuthority'] is False,'prior-reconcile-intent')
    require(a['status']=='PRIOR_0245_SAME_HOLDERS_READMITTED_NO_RELEASE' and a['failedReleaseSha256']==p['failedReleaseSha256']
        and a['oldClaimSha256']==old['claimSha256'] and a['newClaimSha256']!=old['claimSha256']
        and a['enrollmentSha256']!=old['enrollmentSha256'] and a['topologySha256']==old['topologySha256']
        and a['releaseAuthority'] is False and a['checkpoint']==n['checkpoint'] and n['releaseAuthority'] is False
        and covers(a['checkpoint'],plan['checkpoint']) and matches(HEX64,n['receiptSha256']),'prior-reconcile-readmission')
    new={**old,'claimSha256':a['newClaimSha256'],'enrollmentSha256':a['enrollmentSha256']};_identity(new,current=True)
    require(r['old-claim']['status']==r['new-claim']['status']=='CLAIMED_NO_AUTHORITY'
        and r['old-claim']['sha256']==old['claimSha256'] and r['new-claim']['sha256']==new['claimSha256']
        and physical_claim_digest(r['old-claim']['claim'])==old['claimSha256']
        and physical_claim_digest(r['new-claim']['claim'])==new['claimSha256']
        and all(r['old-claim']['claim'][k]==r['new-claim']['claim'][k] for k in r['old-claim']['claim'] if k not in ('instance_id','lease_id'))
        and set(r['old-claim']['claim'])==set(r['new-claim']['claim'])
        and sha(canonical(r['old-topology']))==old['topologySha256'],'prior-reconcile-same-holders')
    require(d['status']=='PRIOR_0245_WHATSAPP_READY_NO_CANDIDATE' and d['failedReleaseSha256']==p['failedReleaseSha256']
        and d['enrollmentSha256']==new['enrollmentSha256'] and d['releaseAuthority'] is False
        and matches(HEX64,d['releaseLogSha256']) and matches(HEX64,d['freshProofSha256']),'prior-reconcile-prior-ready')
    topo=r['old-topology']['roles']
    require(t['status']=='PRIOR_0245_TELEMETRY_RECOVERED' and t['failedReleaseSha256']==p['failedReleaseSha256']
        and t['timerActive'] is True and t['releaseAuthority'] is False
        and t['new']=={'enrollmentSha256':new['enrollmentSha256'],'claimSha256':new['claimSha256'],
        'topologySha256':new['topologySha256'],'node':topo['node']['id'],'nodeImage':old['images']['node']}
        and matches(HEX64,t['exporterSha256']) and matches(HEX64,t['schemaSha256']),'prior-reconcile-telemetry')
    if SECOND_PREFIX+'readmitted' in raw:
        second=latest_recovery(raw)
        require(second['failed-active']==failed and second['failed-plan']==plan and second['old-topology']==r['old-topology']
            and second['old-claim']==r['new-claim'],'prior-reconcile-second-old-authority')
        i2=second['intent'];a2=second['readmitted'];d2=second['release.complete'];t2=second['telemetry-complete'];n2=second['native-checkpoint']
        require(i2['status']=='PRIOR_0245_DRAIN_RECOVERY_INTENT_NO_RELEASE' and i2['oldIdentity']==new
            and i2['planSha256']==p['planSha256'] and i2['oldClaimSha256']==new['claimSha256']
            and i2['failedReleaseSha256']==p['failedReleaseSha256'] and i2['releaseAuthority'] is False,'prior-reconcile-second-intent')
        require(a2['status']=='PRIOR_0245_SAME_HOLDERS_READMITTED_NO_RELEASE' and a2['failedReleaseSha256']==p['failedReleaseSha256']
            and a2['oldClaimSha256']==new['claimSha256'] and a2['newClaimSha256'] not in (old['claimSha256'],new['claimSha256'])
            and a2['enrollmentSha256'] not in (old['enrollmentSha256'],new['enrollmentSha256'])
            and a2['stage']!=a.get('stage') and a2['topologySha256']==new['topologySha256']
            and a2['releaseAuthority'] is False and a2['checkpoint']==n2['checkpoint'] and n2['releaseAuthority'] is False
            and covers(a2['checkpoint'],a['checkpoint']) and matches(HEX64,n2['receiptSha256']),'prior-reconcile-second-readmission')
        c1=second['old-claim'];c2=second['new-claim']
        require(c1['status']==c2['status']=='CLAIMED_NO_AUTHORITY'
            and c1['sha256']==new['claimSha256'] and c2['sha256']==a2['newClaimSha256']
            and physical_claim_digest(c1['claim'])==c1['sha256'] and physical_claim_digest(c2['claim'])==c2['sha256']
            and set(c1['claim'])==set(c2['claim']) and all(c1['claim'][k]==c2['claim'][k] for k in c1['claim'] if k not in ('instance_id','lease_id')),
            'prior-reconcile-second-same-holders')
        new={**new,'claimSha256':a2['newClaimSha256'],'enrollmentSha256':a2['enrollmentSha256']};_identity(new,current=True)
        require(d2['status']=='PRIOR_0245_WHATSAPP_READY_NO_CANDIDATE' and d2['failedReleaseSha256']==p['failedReleaseSha256']
            and d2['enrollmentSha256']==new['enrollmentSha256'] and d2['releaseAuthority'] is False
            and matches(HEX64,d2['releaseLogSha256']) and matches(HEX64,d2['freshProofSha256']),'prior-reconcile-second-ready')
        require(t2['status']=='PRIOR_0245_TELEMETRY_RECOVERED' and t2['failedReleaseSha256']==p['failedReleaseSha256']
            and t2['timerActive'] is True and t2['releaseAuthority'] is False and t2['schemaSha256']==t['schemaSha256']
            and t2['new']=={'enrollmentSha256':new['enrollmentSha256'],'claimSha256':new['claimSha256'],
            'topologySha256':new['topologySha256'],'node':topo['node']['id'],'nodeImage':old['images']['node']}
            and matches(HEX64,t2['exporterSha256']) and t2['exporterSha256']!=t['exporterSha256'],'prior-reconcile-second-telemetry')
        a=a2
    require(live['identity']==new and live['node']==topo['node']['id'] and live['ready'] is True
        and live['writerOpen'] is True and live['sourceRetired'] is True and live_covers(live,a['checkpoint']),
        'prior-reconcile-live-identity')
    return new

def stage(journal,approval_raw,verify_site,profile_sha,read_evidence,verify_physical,verify_new_enrollment,clock,sign_root,verify_root):
    """Append-only receipt under the old journal lock, with active failure intact.

    verify_physical must independently verify all role IDs/images, original
    durable drain and phase artifacts, old baseline slots/prior receipt,
    frozen proof/release logs, fresh signed witness, exporter delivery and
    paused V2 units. verify_new_enrollment must independently verify reviewed
    candidate manifest and new signed baseline/profile metadata without
    changing runtime; both return exactly the owner-pinned evidence digest.
    No default callback and no success state masquerading as old release.
    """
    require(type(journal) is Journal,'prior-reconcile-journal')
    p=approval(approval_raw,verify_site,clock());require(p['profileSha256']==profile_sha,'prior-reconcile-profile')
    with journal.lock() as j:
        name='prior-reconcile-'+p['ticket']
        require(not any(j.path.glob('prior-reconcile-*-intent.json')),'prior-reconcile-attempt-preserved')
        failed=j._checked('active.json');candidate=j._checked('candidate-pipeline-active.json')
        require(not os.path.lexists(j.path/(p['failedReleaseTicket']+'-complete.json')) and
            matches(TICKET,candidate['proofTicket']) and matches(TICKET,candidate['prepareTicket']) and
            j._checked('candidate-proved-'+candidate['proofTicket']+'.json')==candidate and
            not any(os.path.lexists(j.path/('candidate-consumed-'+t+'.json')) for t in (candidate['prepareTicket'],candidate['proofTicket'])),
            'prior-reconcile-failed-has-success')
        claim=j._checked(p['failedReleaseTicket']+'.json')
        require(claim['ticket']==failed['ticket'] and claim['planSha256']==failed['planSha256'] and
            claim['claimedAt']==failed['claimedAt'] and claim['sourceSha']==failed['sourceSha'] and
            claim['phase']=='claimed' and claim['receipts']==[],'prior-reconcile-release-claim')
        plan,raw,live=read_evidence();new=evidence(p,failed,plan,candidate,raw,live)
        stable=verify_physical(p,failed,plan,candidate,raw,live)
        require(matches(HEX64,stable) and verify_new_enrollment(p,new,stable)==p['newEvidenceSha256'],'prior-reconcile-independent-proof')
        claim_at=clock();require(p['approvedAt']<=claim_at<p['expiresAt'],'prior-reconcile-expired-before-claim')
        approval_sha=sha(approval_raw)
        j._write(name+'-intent.json',{'approval':p,'approvalEnvelope':approval_raw.decode('ascii'),'approvalSha256':approval_sha,
          'claimedAt':claim_at,'physicalEvidenceSha256':stable,'releaseAuthority':False},exclusive=True)
        pl,again,ll=read_evidence()
        require(j._checked('active.json')==failed and j._checked('candidate-pipeline-active.json')==candidate and pl==plan and again==raw
          and evidence(p,failed,pl,candidate,again,ll)==new and verify_physical(p,failed,pl,candidate,again,ll)==stable
          and verify_new_enrollment(p,new,stable)==p['newEvidenceSha256'],'prior-reconcile-drift-after-claim')
        receipt={'protocol':ROOT_PROTOCOL,'kind':'root-failed-release-prior-restored-no-release','ticket':p['ticket'],
         'claimedAt':claim_at,'approvalSha256':approval_sha,'failedReleaseSha256':p['failedReleaseSha256'],
         'failedReleaseTicket':p['failedReleaseTicket'],'planSha256':p['planSha256'],'oldProfileSha256':profile_sha,
         'newProfileSha256':p['newProfileSha256'],'priorReleaseReceiptSha256':p['priorReleaseReceiptSha256'],
         'recoveryEvidenceSha256':p['recoveryEvidenceSha256'],'newEvidenceSha256':p['newEvidenceSha256'],
         'physicalEvidenceSha256':stable,'current':new,'releaseAuthority':False,
         'candidateProofSha256':p['candidateProofSha256'],'newBaselineSha256':p['newBaselineSha256'],
         'newCodeManifestSha256':p['newCodeManifestSha256'],'oldBuilderTreeSha':p['oldBuilderTreeSha'],'newBuilderTreeSha':p['newBuilderTreeSha']}
        payload=canonical(receipt);signature=sign_root(ROOT_PROTOCOL.encode()+b'\n'+payload)
        env=canonical({'payload':payload.decode('ascii'),'signature':base64.b64encode(signature).decode('ascii')})
        require(signed(env,ROOT_PROTOCOL,verify_root)==receipt,'prior-reconcile-root-signature')
        # Neither old active journal is consumed or replaced. An activation
        # adapter must later seal this old generation and enroll the successor
        # only after independent Site acknowledgment of this exact receipt.
        j._write(name+'-terminal.json',{'receipt':receipt,'envelope':env.decode('ascii'),'envelopeSha256':sha(env)},exclusive=True)
        return env


def reenrollment_evidence(p,new,stable,old_profile,new_profile,old_host,new_host,old_baseline,new_baseline,
                          new_manifest,recovery_raw,baseline_public,baseline_pin,verify_reviewed,read_slot):
    """Pure verification of proposed new *executor* generation; no switch.

    New profile explicitly names priorRestoreEvidenceSha256, so the old
    canonical legacy terminal cannot masquerade as current authority.
    The new generation preserves baseline source, version, slots, bytes,
    capabilities, signing keys and prior historical receipt. Its runtime
    evidence module and host metadata must be separately reviewed. Root's
    physical callback (stable) must be fresh and bound to this same recovery.
    """
    from github_node_pack_v2 import verify_enrollment
    PROFILE_FIELDS={'protocol','capabilities','slots','fixtureSha256','evidenceSha256','hostProfileSha256','priorLegacyReceiptSha256','siteSPKI','siteKeySha256','workflowSha256','builderTreeSha'}
    old=decode(old_profile,32768);nxt=decode(new_profile,32768)
    require(fields(old,PROFILE_FIELDS) and fields(nxt,PROFILE_FIELDS|{'priorRestoreEvidenceSha256'})
        and old['protocol']==nxt['protocol']=='odisseu-contabo-local-node-service-v2'
        and old['capabilities']==nxt['capabilities']==['node']
        and sha(old_profile)==p['profileSha256'] and sha(new_profile)==p['newProfileSha256']
        and nxt['priorRestoreEvidenceSha256']==p['recoveryEvidenceSha256'] and old['builderTreeSha']==p['oldBuilderTreeSha'] and nxt['builderTreeSha']==p['newBuilderTreeSha']
        and old['priorLegacyReceiptSha256']==nxt['priorLegacyReceiptSha256']==p['priorReleaseReceiptSha256']
        and all(old[k]==nxt[k] for k in PROFILE_FIELDS-{'evidenceSha256','hostProfileSha256','workflowSha256','builderTreeSha'})
        and sha(old_host)==old['hostProfileSha256'] and sha(new_host)==nxt['hostProfileSha256']
        and sha(new_manifest)==p['newCodeManifestSha256'],'prior-reenroll-profile-pins')
    require(recovery_shape(recovery_raw) and
        sha(canonical({k:sha(v) for k,v in recovery_raw.items()}))==p['recoveryEvidenceSha256'],'prior-reenroll-recovery-pin')
    latest=latest_recovery(recovery_raw);recovered=latest['readmitted'];telem=latest['telemetry-complete']
    before=decode(old_host,32768);after=decode(new_host,32768)
    allow={'initial','initialStage','initialStatus','initialExporterSha256'}
    require(set(before)==set(after) and all(before[k]==after[k] for k in before if k not in allow)
        and before['initial']['revision']==new['revision'] and before['initial']['version']==new['version']
        and all(before['initial'][k]==new[k] for k in ('images','schemaSha256','topologySha256'))
        and before['initial']['enrollmentSha256']!=new['enrollmentSha256'] and before['initial']['claimSha256']!=new['claimSha256']
        and after['initial']==new and after['initialStatus']=='NODE_SUCCESSOR_READMITTED_NO_RELEASE'
        and after['initialStage']==recovered['stage'] and after['initialStage'].startswith('release-') and matches(HEX64,after['initialStage'].removeprefix('release-'))
        and after['initialExporterSha256']==telem['exporterSha256'] and matches(HEX64,after['initialExporterSha256']) and after['initialExporterSha256']!=before['initialExporterSha256'],
        'prior-reenroll-host-pin')
    require(sha(old_baseline)==p['oldBaselineSha256'] and sha(new_baseline)==p['newBaselineSha256'],'prior-reenroll-old-baseline')
    b,policy=verify_enrollment(old_baseline,baseline_public,baseline_pin)
    nb,np=verify_enrollment(new_baseline,baseline_public,baseline_pin)
    require(nb=={**b,'profileSha256':p['newProfileSha256']} and policy.profile_sha==p['profileSha256']
        and np.profile_sha==p['newProfileSha256'] and b['previousSourceSha']==new['revision'] and b['previousVersion']==new['version']
        and b['slots']==old['slots'] and b['fixtureSha256']==old['fixtureSha256']
        and {k:sha(read_slot(k,policy)) for k in policy.slots}==b['baselineFileHashes'],'prior-reenroll-baseline-same-bytes')
    require(verify_reviewed(p,nxt,new_manifest) is True and matches(HEX64,stable),'prior-reenroll-reviewed-source')
    return sha(canonical({'protocol':ROOT_PROTOCOL,'reviewedSourceSha':p['reviewedSourceSha'],'physicalEvidenceSha256':stable,
        'oldProfileSha256':sha(old_profile),'newProfileSha256':sha(new_profile),'newHostProfileSha256':sha(new_host),
        'newBaselineSha256':sha(new_baseline),'newCodeManifestSha256':sha(new_manifest),'priorRestoreEvidenceSha256':p['recoveryEvidenceSha256'],
        'releaseAuthority':False}))

ACK_PROTOCOL=PROTOCOL+'-activate'
ACK_FIELDS={'protocol','action','ticket','rootReceiptSha256','oldProfileSha256','newProfileSha256',
 'newEvidenceSha256','newBaselineSha256','newCodeManifestSha256','approvedAt','expiresAt','releaseAuthority'}

def verify_activation_ack(raw,verify_site,root_envelope,verify_root,approval_envelope,now,new_baseline,new_manifest):
    """Validate separate owner acknowledgment of exact signed root receipt.

    This does not activate files. The eventual root installer must hold the
    old journal lock, reverify current authority and complete manifest/host
    provenance, seal an archive of the *entire* failed old generation, then
    switch profile/transport/baseline and a distinct recovered-genesis proof.
    V2 timers must remain stopped until independent Site readback accepts it.
    """
    a=signed(raw,ACK_PROTOCOL,verify_site);r=signed(root_envelope,ROOT_PROTOCOL,verify_root)
    prior=approval(approval_envelope,verify_site,r['claimedAt'])
    require(fields(r,{'protocol','kind','ticket','claimedAt','approvalSha256','failedReleaseSha256','failedReleaseTicket',
       'planSha256','oldProfileSha256','newProfileSha256','priorReleaseReceiptSha256','recoveryEvidenceSha256','newEvidenceSha256',
       'physicalEvidenceSha256','current','releaseAuthority','candidateProofSha256','newBaselineSha256','newCodeManifestSha256','oldBuilderTreeSha','newBuilderTreeSha'}) and
       all(matches(HEX64,r[k]) for k in r if k.endswith('Sha256')) and
       all(r[k]==prior[k] for k in ('failedReleaseSha256','failedReleaseTicket','planSha256','priorReleaseReceiptSha256','recoveryEvidenceSha256','candidateProofSha256','newBaselineSha256','newCodeManifestSha256','oldBuilderTreeSha','newBuilderTreeSha')),
       'prior-reconcile-root-receipt')
    _identity(r['current'],current=True)
    require(fields(a,ACK_FIELDS) and a['protocol']==ACK_PROTOCOL and a['action']=='activate-recovered-profile'
        and a['releaseAuthority'] is False and a['ticket']==r['ticket']==prior['ticket']
        and r['protocol']==ROOT_PROTOCOL and r['kind']=='root-failed-release-prior-restored-no-release'
        and r['releaseAuthority'] is False and prior['releaseAuthority'] is False
        and r['approvalSha256']==sha(approval_envelope) and a['rootReceiptSha256']==sha(root_envelope)
        and a['oldProfileSha256']==r['oldProfileSha256']==prior['profileSha256']
        and a['newProfileSha256']==r['newProfileSha256']==prior['newProfileSha256']
        and a['newEvidenceSha256']==r['newEvidenceSha256']==prior['newEvidenceSha256']
        and a['newBaselineSha256']==r['newBaselineSha256']==prior['newBaselineSha256']==sha(new_baseline)
        and a['newCodeManifestSha256']==r['newCodeManifestSha256']==prior['newCodeManifestSha256']==sha(new_manifest)
        and type(now) is int and type(a['approvedAt']) is int and type(a['expiresAt']) is int
        and prior['approvedAt']<=r['claimedAt']<prior['expiresAt']
        and r['claimedAt']<=a['approvedAt']<=now<a['expiresAt']<=a['approvedAt']+1800,
        'prior-reconcile-activation-ack')
    return a
