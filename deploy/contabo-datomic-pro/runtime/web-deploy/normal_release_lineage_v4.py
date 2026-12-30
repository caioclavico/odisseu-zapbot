"""Independent verifier for successful normal V2 release lineage after a
recovered genesis. Legacy publish priorReleaseReceiptSha256 stays null.
Root derives predecessor only from exact completed local records and
authenticated public baseline rotation chain.
"""
import os,re
from plan_contract import canonical,decode,fields,require,matches,sha,HEX64,TICKET
from preparation_bridge import read_exact
from phase_journal import Journal,PHASES
from lifecycle_v2 import _identity,CANDIDATE_FIELDS,covers,native_live
from github_node_pack_v2 import verify_enrollment
from baseline_rotation_v2 import verify_rotation
MAX_NORMAL=8

def verify_chain(base,journal,profile_sha,anchor,baseline_public,baseline_pin,*,failed=None):
    require(type(journal) is Journal and journal.locked and matches(HEX64,profile_sha) and anchor['profileSha256']==profile_sha and matches(HEX64,anchor['rootReceiptSha256']) and matches(HEX64,anchor['activationCompleteSha256']),'normal-lineage-anchor')
    current=anchor['current'];_identity(current,current=True)
    seed=read_exact(base/'public-baseline.json',journal.owner_uid,0o400,65536);baseline=seed
    b,policy=verify_enrollment(seed,baseline_public,baseline_pin)
    require(policy.profile_sha==profile_sha and (b['previousSourceSha'],b['previousVersion'])==(current['revision'],current['version']),'normal-lineage-seed')
    rows=[];claims=[]
    for f in journal.path.iterdir():
        if re.fullmatch('[a-f0-9]{48}-complete\\.json',f.name):rows.append(journal._checked(f.name))
        elif re.fullmatch('[a-f0-9]{48}\\.json',f.name):claims.append(journal._checked(f.name))
    rows.sort(key=lambda t:t['claimedAt'])
    require(len(rows)<=MAX_NORMAL and len({r['claimedAt'] for r in rows})==len(rows),'normal-lineage-bound')
    expected={r['ticket'] for r in rows}
    if failed is not None:
        require(failed==journal._checked('active.json') and failed['state']=='failed-preserved' and failed['ticket'] not in expected,'normal-lineage-failed')
        expected.add(failed['ticket'])
    else:require(not os.path.lexists(journal.path/'active.json'),'normal-lineage-active')
    require({c['ticket'] for c in claims}==expected and len(claims)==len(expected),'normal-lineage-orphan-claim')
    previous_receipt=anchor['rootReceiptSha256'];edges=[];last_checkpoint=None;last_stage=None;last_exporter=None
    claim_ids={current['claimSha256']};enroll_ids={current['enrollmentSha256']};topologies={current['topologySha256']}
    for terminal in rows:
        ticket=terminal['ticket'];require(matches(TICKET,ticket) and terminal==journal._checked(ticket+'-complete.json'),'normal-lineage-terminal')
        claim=journal._checked(ticket+'.json')
        require(terminal['state']=='complete' and terminal['phase']=='completed' and [r['phase'] for r in terminal['receipts']]==list(PHASES) and all(matches(HEX64,r['sha256']) for r in terminal['receipts']) and all(claim[k]==terminal[k] for k in ('ticket','planSha256','sourceSha','version','claimedAt','announcement')) and claim['phase']=='claimed' and claim['receipts']==[],'normal-lineage-terminal-claim')
        raw=read_exact(base/'plans'/(terminal['planSha256']+'.json'),journal.owner_uid,0o400,65536);plan=decode(raw,65536)
        require(sha(raw)==terminal['planSha256'] and plan['profileSha256']==profile_sha and plan['current']==current and plan['operation']=='publish' and plan['changedRoles']==['node'] and plan['schemaChange'] is False and plan['announcement']['mode']=='none' and plan['priorReleaseReceiptSha256'] is None and (plan['sourceSha'],plan['version'])==(terminal['sourceSha'],terminal['version']) and plan['candidate']['images']['writer']==current['images']['writer'] and plan['candidate']['schemaSha256']==current['schemaSha256'],'normal-lineage-plan')
        if last_checkpoint is not None:require(covers(plan['checkpoint'],last_checkpoint),'normal-lineage-basis-regression')
        phase_root=base/'transactions'/terminal['planSha256']/terminal['planSha256'];completed=None
        for receipt in terminal['receipts']:
            body=read_exact(phase_root/(receipt['phase']+'.json'),journal.owner_uid,0o400,65536)
            require(sha(body)==receipt['sha256'],'normal-lineage-phase')
            value=decode(body,65536);require(value['phase']==receipt['phase'] and value['planSha256']==terminal['planSha256'],'normal-lineage-phase-plan')
            if receipt['phase']=='completed':completed=body
            if receipt['phase']=='telemetry_restored':telemetry=value
        q=decode(completed,65536);require(fields(q,{'phase','planSha256','stateReceiptSha256','checkpoint','nativeLive','identity','extra'}) and q['extra'] is None and matches(HEX64,q['stateReceiptSha256']),'normal-lineage-completed')
        nxt=q['identity'];_identity(nxt,current=True)
        require(all(nxt[k]==plan['candidate'][k] for k in CANDIDATE_FIELDS) and nxt['claimSha256'] not in claim_ids and nxt['enrollmentSha256'] not in enroll_ids and nxt['topologySha256'] not in topologies and covers(q['checkpoint'],plan['checkpoint']) and native_live(q['nativeLive'],q['checkpoint'])['kind']=='signed-witness','normal-lineage-completed-identity')
        claim_ids.add(nxt['claimSha256']);enroll_ids.add(nxt['enrollmentSha256']);topologies.add(nxt['topologySha256'])
        repin=read_exact(base/'transactions'/terminal['planSha256']/'repin'/'complete.json',journal.owner_uid,0o400,65536);rep=decode(repin)
        require(telemetry['extra']['repinSha256']==sha(repin) and rep["status"]=='SITE_TELEMETRY_REPIN_COMPLETE' and matches(HEX64,rep["exporterSha256"]),'normal-lineage-telemetry')
        last_stage='release-'+terminal['planSha256'];last_exporter=rep["exporterSha256"]
        consumed=[]
        for f in journal.path.glob('candidate-consumed-*.json'):
            r=journal._checked(f.name)
            if r['terminalSha256']==sha(canonical(terminal)) and f.name=='candidate-consumed-'+r['prepared']['prepareTicket']+'.json':consumed.append(r)
        require(len(consumed)==1,'normal-lineage-consume');c=consumed[0];p=c['prepared']
        require(c['state']=='consumed' and c['planSha256']==terminal['planSha256'] and matches(TICKET,p['proofTicket']) and matches(TICKET,p['prepareTicket']) and p['prepareTicket']!=p['proofTicket'] and c==journal._checked('candidate-consumed-'+p['proofTicket']+'.json') and p['stage']=='proved' and all(p[k]==plan[k] for k in ('current','candidate','sourceSha','version','profileSha256','checkpoint')) and p['proofsSha256']==sha(canonical(plan['proofs'])),'normal-lineage-consume-pair')
        rot=read_exact(base/'baseline-rotations'/(ticket+'.json'),journal.owner_uid,0o400,65536);r,next_baseline=verify_rotation(rot,baseline,baseline_public,baseline_pin)
        require(r['releaseTicket']==ticket and r['releaseReceiptSha256']==sha(canonical(terminal)) and r['consumeReceiptSha256']==sha(canonical(c)) and r['profileSha256']==profile_sha,'normal-lineage-rotation')
        edge={'previousReceiptSha256':previous_receipt,'releaseTicket':ticket,'releaseReceiptSha256':sha(canonical(terminal)),'planSha256':terminal['planSha256'],'consumeReceiptSha256':sha(canonical(c)),'rotationSha256':sha(rot),'previousBaselineSha256':sha(baseline),'nextBaselineSha256':sha(next_baseline),'priorIdentity':current,'current':nxt,'completedPhaseEnvelope':completed.decode('ascii'),'terminalEnvelope':canonical(terminal).decode('ascii'),'rotationEnvelope':rot.decode('ascii')}
        edges.append(edge);current=nxt;baseline=next_baseline;previous_receipt=edge['releaseReceiptSha256'];last_checkpoint=q['checkpoint']
    if failed is not None:
        fplan=decode(read_exact(base/'plans'/(failed['planSha256']+'.json'),journal.owner_uid,0o400,65536))
        require(sha(canonical(fplan))==failed['planSha256'] and fplan['current']==current and fplan['profileSha256']==profile_sha and fplan['priorReleaseReceiptSha256'] is None and (last_checkpoint is None or covers(fplan['checkpoint'],last_checkpoint)),'normal-lineage-failed-predecessor')
    return {'edges':edges,'normalLineageSha256':sha(canonical(edges)),'normalPriorReleaseReceiptSha256':previous_receipt,'current':current,'seedBaseline':seed,'effectiveBaseline':baseline,'lastCheckpoint':last_checkpoint,'lastStage':last_stage,'lastExporterSha256':last_exporter}

def advance_event(lineage,anchor,code_manifest_sha):
    require(lineage['edges'] and sha(canonical(lineage['edges']))==lineage['normalLineageSha256'] and matches(HEX64,code_manifest_sha),'normal-lineage-event')
    return {'kind':'recovery-root-normal-advance-v1','profileSha256':anchor['profileSha256'],'codeManifestSha256':code_manifest_sha,'parentRootReceiptSha256':anchor['rootReceiptSha256'],'parentActivationCompleteSha256':anchor['activationCompleteSha256'],'normalLineageSha256':lineage['normalLineageSha256'],'edges':lineage['edges'],'releaseAuthority':False}
