"""Explicit no-release abandonment of a failed, image-only candidate.

The installed root caller must independently verify the old physical runtime,
legacy receipt and baseline, and supply the exact successor artifact provenance.
No Docker, network, DB, shell, ticket minting, or profile mutation here.
"""
import base64,os,re
from pathlib import Path
from plan_contract import canonical,decode,require,fields,sha,matches,HEX40,HEX64,TICKET,VERSION
from preparation_bridge import directory
from lifecycle_v2 import live_covers

PROTOCOL='odisseu-contabo-candidate-abandon-v2'
ACTIVE='candidate-pipeline-active.json'
APPROVAL={'protocol','action','ticket','failedSourceSha','version','profileSha256','prepareTicket','proofTicket',
          'failureReceiptSha256','priorReleaseReceiptSha256','previousSourceSha','previousVersion','successorSourceSha',
          'successorArtifactId','successorArtifactRun','successorArtifactSha256','successorArtifactSize','approvedAt','expiresAt','releaseAuthority'}
MAX_ARTIFACT=64*1024*1024

def verify_approval(raw,verify,now):
    e=decode(raw,16384)
    require(fields(e,{'payload','signature'}) and type(e['payload']) is str and type(e['signature']) is str
        and re.fullmatch(r'[A-Za-z0-9+/]{86}==',e['signature']),'abandon-envelope')
    payload=e['payload'].encode('ascii');sig=base64.b64decode(e['signature'],validate=True)
    require(len(sig)==64 and verify(PROTOCOL.encode()+b'\n'+payload,sig) is True,'abandon-signature')
    p=decode(payload,8192)
    require(fields(p,APPROVAL) and p['protocol']==PROTOCOL and p['action']=='abandon' and p['releaseAuthority'] is False and
        all(matches(TICKET,p[k]) for k in ('ticket','prepareTicket','proofTicket')) and
        len({p[k] for k in ('ticket','prepareTicket','proofTicket')})==3 and
        all(matches(HEX40,p[k]) for k in ('failedSourceSha','previousSourceSha','successorSourceSha')) and
        len({p[k] for k in ('failedSourceSha','previousSourceSha','successorSourceSha')})==3 and
        all(matches(HEX64,p[k]) for k in ('profileSha256','failureReceiptSha256','priorReleaseReceiptSha256','successorArtifactSha256')) and
        all(matches(VERSION,p[k]) for k in ('version','previousVersion')) and
        tuple(map(int,p['version'][1:].split('.')))>tuple(map(int,p['previousVersion'][1:].split('.'))) and
        all(type(p[k]) is int and p[k]>0 for k in ('successorArtifactId','successorArtifactRun','successorArtifactSize')) and
        p['successorArtifactSize']<=MAX_ARTIFACT and type(now) is int and
        type(p['approvedAt']) is int and type(p['expiresAt']) is int and
        p['approvedAt']<=now<p['expiresAt']<=p['approvedAt']+1800,'abandon-approval')
    return p

def verify_image_only(root,source,uid):
    """Offline proof folder can contain only fixed image-test contexts. Any
    successful image receipt, backup, protected window or other file blocks."""
    d=Path(root)/'candidates'/source/'proofs';directory(d,uid,0o700)
    names={x.name for x in d.iterdir()}
    require(names<={'previous-image-proof','candidate-image-proof'},'abandon-not-image-only')
    for f in d.iterdir():directory(f,uid,0o700)
    return True

def abandon(journal,root,approval_raw,verify_site,profile,observe,verify_incumbent,verify_successor,clock,*,owner_uid=0):
    """No authority. verify_incumbent is enrolled root-local physical evidence:
    exact controller/8 holders, signed baseline slots, prior receipt and
    source retired; returns a digest, never a Site-supplied assertion."""
    with journal.lock() as j:
        p=verify_approval(approval_raw,verify_site,clock())
        require(p['profileSha256']==profile.sha256 and profile.capabilities==frozenset({'node'}),'abandon-profile')
        s=j._checked(ACTIVE)
        require(s['stage']=='failed-preserved' and s['releaseAuthority'] is False and
            sha(canonical(s))==p['failureReceiptSha256'] and
            (s['sourceSha'],s['version'],s['profileSha256'],s['prepareTicket'],s['proofTicket'])==
            (p['failedSourceSha'],p['version'],p['profileSha256'],p['prepareTicket'],p['proofTicket']) and
            (s['current']['revision'],s['current']['version'])==(p['previousSourceSha'],p['previousVersion']) and
            'proofsSha256' not in s,'abandon-failed-generation')
        prep=j._checked('candidate-prepared-'+p['prepareTicket']+'.json')
        require(prep['stage']=='prepared' and sha(canonical(prep))==s['prepareReceiptSha256'] and
            all(s[k]==v for k,v in prep.items() if k!='stage'),'abandon-prepared-pin')
        for action,t in (('prepare',p['prepareTicket']),('prove',p['proofTicket'])):
            q=j._checked('candidate-ticket-'+t+'.json')
            require(q['ticket']==t and q['action']==action and (q['sourceSha'],q['version'])==
                (p['failedSourceSha'],p['version']) and
                not os.path.lexists(j.path/('candidate-consumed-'+t+'.json')) and
                not os.path.lexists(j.path/('candidate-proved-'+t+'.json')),'abandon-ticket-pin')
            if action=='prove':require(q['prepareTicket']==p['prepareTicket'] and
                q['prepareReceiptSha256']==s['prepareReceiptSha256'],'abandon-proof-ticket')
        require(not os.path.lexists(j.path/'active.json'),'abandon-release-active')
        # This first canonical V2 generation has no V2 release claim whatsoever.
        require(not any(re.fullmatch(r'[a-f0-9]{48}(?:-complete)?\.json',f.name) for f in j.path.iterdir()),
            'abandon-prior-v2-release')
        require(not any(f.name.startswith('candidate-abandon-') for f in j.path.iterdir()),'abandon-already-attempted')
        require({f.stem.removeprefix('candidate-ticket-') for f in j.path.glob('candidate-ticket-*.json')}==
            {p['prepareTicket'],p['proofTicket']},'abandon-foreign-candidate')
        require(verify_image_only(root,p['failedSourceSha'],owner_uid),'abandon-image-evidence')
        def evidence():
            live=observe()
            require(live['identity']==s['current'] and live['ready'] is True and live['writerOpen'] is True and
                live['sourceRetired'] is True and live_covers(live,s['checkpoint']),'abandon-incumbent-drift')
            digest=verify_incumbent(p,s,live)
            require(matches(HEX64,digest),'abandon-incumbent-proof');return digest
        successor_evidence=verify_successor(p)
        require(matches(HEX64,successor_evidence),'abandon-successor-provenance')
        observed=evidence()
        claimed=clock();require(p['approvedAt']<=claimed<p['expiresAt'],'abandon-expired-before-claim')
        name='candidate-abandon-'+p['ticket']
        approval_sha=sha(approval_raw)
        j._write(name+'-intent.json',{'approval':p,'approvalSha256':approval_sha,'approvalEnvelope':approval_raw.decode('ascii'),
            'claimedAt':claimed,'failed':s,'incumbentEvidenceSha256':observed,'successorEvidenceSha256':successor_evidence,'releaseAuthority':False},exclusive=True)
        require(j._checked(ACTIVE)==s and verify_image_only(root,p['failedSourceSha'],owner_uid),'abandon-final-phase')
        final=evidence()
        require(verify_successor(p)==successor_evidence,'abandon-successor-provenance-drift')
        receipt={'kind':'root-candidate-abandoned-v2','ticket':p['ticket'],'approvalSha256':approval_sha,
            'failedSourceSha':p['failedSourceSha'],'proofTicket':p['proofTicket'],'failureReceiptSha256':p['failureReceiptSha256'],
            'profileSha256':p['profileSha256'],'claimedAt':claimed,'priorReleaseReceiptSha256':p['priorReleaseReceiptSha256'],
            'releaseAuthority':False}
        record={'approval':p,'approvalSha256':approval_sha,'failed':s,'incumbentEvidenceSha256':final,
            'receipt':receipt,'successorEvidenceSha256':successor_evidence,'state':'abandoned-no-release'}
        receipt['abandonReceiptSha256']=sha(canonical(record))
        j._write(name+'-terminal.json',record,exclusive=True)
        # Archive original exact active bytes, do not rewrite as completed.
        archive=j.path/(name+'-active.json');require(not os.path.lexists(archive),'abandon-archive-exists')
        os.rename(j.path/ACTIVE,archive);j._syncdir()
        return receipt

def abandoned_claims(j,successor=None,verify_successor=None):
    """Return independently checked abandoned claim tickets. A pending exact
    successor is exclusive; intent-only or unarchived terminal blocks all."""
    require(j.locked,'abandon-history-lock')
    names=[f.name for f in j.path.glob('candidate-abandon-*-intent.json')]
    require(len(names)<=1,'abandon-multiple-generations')
    if not names:return set()
    n=names[0].removesuffix('-intent.json');i=j._checked(names[0]);r=j._checked(n+'-terminal.json');a=j._checked(n+'-active.json')
    p=i['approval'];t=r['receipt']
    bare={**r,'receipt':{k:v for k,v in t.items() if k!='abandonReceiptSha256'}}
    require(n=='candidate-abandon-'+p['ticket'] and r['approval']==p and r['approvalSha256']==i['approvalSha256']==sha(i['approvalEnvelope'].encode('ascii')) and
        r['state']=='abandoned-no-release' and a==i['failed']==r['failed'] and sha(canonical(a))==p['failureReceiptSha256'] and
        t['abandonReceiptSha256']==sha(canonical(bare)) and t['claimedAt']==i['claimedAt'] and
        r['successorEvidenceSha256']==i['successorEvidenceSha256'] and matches(HEX64,r['successorEvidenceSha256']) and
        t['releaseAuthority'] is False and t['kind']=='root-candidate-abandoned-v2','abandon-terminal-pin')
    old={p['prepareTicket'],p['proofTicket']}
    matches_new=[]
    for f in j.path.glob('candidate-ticket-*.json'):
        q=j._checked(f.name)
        if q['ticket'] in old:continue
        if q['action']=='prepare' and q['sourceSha']==p['successorSourceSha']:
            require((q['version'],q['artifactSha256'],q['artifactSize'])==
                (p['version'],p['successorArtifactSha256'],p['successorArtifactSize']),'abandon-successor-claim')
            matches_new.append(q)
    require(len(matches_new)<=1,'abandon-successor-duplicate')
    if successor is not None and not matches_new:
        require((successor['sourceSha'],successor['version'],successor['artifactSha256'],successor['artifactSize'])==
            (p['successorSourceSha'],p['version'],p['successorArtifactSha256'],p['successorArtifactSize']),
            'abandon-exact-successor-only')
        require(callable(verify_successor) and verify_successor(p)==r['successorEvidenceSha256'],
            'abandon-current-successor-provenance')
    elif successor is not None and matches_new:
        require(os.path.lexists(j.path/('candidate-consumed-'+matches_new[0]['ticket']+'.json')),
            'abandon-successor-unresolved')
    return old

def completion(journal,ticket):
    """Read-only resend of a fully durable terminal (never rerun abandon)."""
    require(matches(TICKET,ticket),'abandon-completion-ticket')
    with journal.lock() as j:
        require(abandoned_claims(j),'abandon-completion-unavailable')
        return j._checked('candidate-abandon-'+ticket+'-terminal.json')['receipt']

def verify_successor_metadata(p,api):
    """Root independent, fixed GitHub read API; byte digest additionally
    verified by the normal CandidatePipeline when preparing the successor."""
    from github_node_provenance_v2 import BASE,REPO_ID,WORKFLOW,repository
    source=p['successorSourceSha'];run_id=p['successorArtifactRun'];artifact_id=p['successorArtifactId']
    master=api(BASE+'/git/ref/heads/master')
    require(repository(api(BASE)) and master.get('ref')=='refs/heads/master' and
        master.get('object',{}).get('type')=='commit' and master['object'].get('sha')==source,'abandon-master')
    wf=api(BASE+'/actions/workflows/contabo-node-successor-v2.yml')
    run=api(BASE+'/actions/runs/'+str(run_id))
    require(wf.get('path')==WORKFLOW and wf.get('state')=='active' and
        run.get('id')==run_id and run.get('workflow_id')==wf['id'] and run.get('head_sha')==source and
        run.get('head_branch')=='master' and run.get('event')=='push' and run.get('run_attempt')==1 and
        run.get('status')=='completed' and run.get('conclusion')=='success' and
        run.get('path')==WORKFLOW and repository(run.get('repository')) and repository(run.get('head_repository')),
        'abandon-successor-run')
    a=api(BASE+'/actions/artifacts/'+str(artifact_id));r=a.get('workflow_run',{})
    require(a.get('id')==artifact_id and a.get('name')=='contabo-node-successor-'+source and a.get('expired') is False and
        type(a.get('size_in_bytes')) is int and a['size_in_bytes']==p['successorArtifactSize'] and
        a.get('digest')=='sha256:'+p['successorArtifactSha256'] and r.get('id')==run_id and
        r.get('repository_id')==r.get('head_repository_id')==REPO_ID and r.get('head_branch')=='master' and
        r.get('head_sha')==source and api(BASE+'/git/ref/heads/master')==master,'abandon-successor-artifact')
    return sha(canonical({'sourceSha':source,'runId':run_id,'artifactId':artifact_id,
        'artifactSha256':p['successorArtifactSha256'],'artifactSize':p['successorArtifactSize'],'releaseAuthority':False}))

def verify_incumbent_snapshot(p,s,live,expected,actual,verify_legacy,baseline_hashes,read_slot_hashes):
    """Expected is a separately admitted ROOT-local read-only snapshot,
    never from Site ticket: controller PID/start + all eight holder IDs/start.
    The installed reader must run the existing exact topology/witness guard.
    """
    require(fields(expected,{'controller','holders','profileSha256','identity'}) and actual==expected and
        expected['profileSha256']==p['profileSha256'] and expected['identity']==s['current']==live['identity'] and
        fields(expected['controller'],{'pid','startedAt','codeSha256'}) and type(expected['controller']['pid']) is int and
        expected['controller']['pid']>0 and matches(HEX64,expected['controller']['codeSha256']) and
        type(expected['controller']['startedAt']) is str and bool(expected['controller']['startedAt']) and
        set(expected['holders'])=={'node','writer','writer-tunnel','peer','peer-tunnel','native-reader','postgres','transactor'} and
        all(fields(v,{'id','image','pid','startedAt'}) and matches(HEX64,v['id']) and
            type(v['pid']) is int and v['pid']>0 and type(v['startedAt']) is str and bool(v['startedAt'])
            for v in expected['holders'].values()) and len({v['id'] for v in expected['holders'].values()})==8,
        'abandon-incumbent-exact-pins')
    require(verify_legacy(p['priorReleaseReceiptSha256'],live) is True and
        type(baseline_hashes) is dict and bool(baseline_hashes) and
        all(matches(HEX64,x) for x in baseline_hashes.values()) and read_slot_hashes()==baseline_hashes,
        'abandon-baseline-receipt')
    return sha(canonical({'snapshot':actual,'baselineHashSha256':sha(canonical(baseline_hashes)),
         'priorReleaseReceiptSha256':p['priorReleaseReceiptSha256'],'releaseAuthority':False}))
