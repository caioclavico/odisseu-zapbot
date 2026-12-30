"""Read-only fixed host diagnosis adapter. No maintenance verbs, no service
start/stop, no native scan (scan can start observer), no DB/socket writes.
"""
import os
from plan_contract import canonical,decode,require,sha,fields,matches,HEX64
from preparation_bridge import read_exact
from lifecycle_proofs_v2 import RootProofs
from root_node_controls_v2 import DRAIN_REFUSAL_LABELS

def classify_reason(raw):
    if raw is None:return None
    r=decode(raw,16384)
    reason=r.get('reason')
    if reason not in DRAIN_REFUSAL_LABELS:return 'unknown'
    if reason.startswith(('host-stop-journal','host-stop-manager','host-revocation-journal')):return 'controller-journal'
    if reason.startswith(('host-controller','host-service','host-execstart','host-revocation-controller')):return 'controller-identity'
    if reason in ('host-drain-counters','host-draining','host-frozen-active-read','host-frozen-write','host-writer-open','admitted-stopped-drain'):return 'drain-counters'
    if reason in ('host-source-not-retired','admitted-prior-source'):return 'source-fenced'
    if 'topology' in reason or reason in ('host-inspect-drift','admitted-active-holders','admitted-light-holder'):return 'topology-drift'
    return 'unknown'

def observe(host,p,failed,candidate):
    base=host.base;plan_raw=read_exact(base/'plans'/(p['planSha256']+'.json'),0,0o400,65536)
    plan=decode(plan_raw,65536)
    require(sha(plan_raw)==p['planSha256'] and plan['profileSha256']==p['profileSha256'] and plan['sourceSha']==p['failedSourceSha'] and plan['current']==p['priorIdentity'] and plan['operation']=='publish' and plan['changedRoles']==['node'] and plan['schemaChange'] is False and plan['announcement']['mode']=='none','independent-diagnose-plan')
    require(RootProofs(base/'candidates'/plan['sourceSha']).verify(plan),'independent-diagnose-proofs')
    tx=base/'transactions'/failed['planSha256'];phases=tx/failed['planSha256']
    for rec in failed['receipts']:
        require(rec['phase'] in ('preflight','backup_verified') and sha(read_exact(phases/(rec['phase']+'.json'),0,0o400,65536))==rec['sha256'],'independent-diagnose-phase')
    require(failed['phase']=='writer_drained' and [r['phase'] for r in failed['receipts']]==['preflight','backup_verified'] and not os.path.lexists(phases/'writer_drained.json') and not any(os.path.lexists(tx/n) for n in ('staged','promotion','repin')),'independent-diagnose-phase')
    reason_path=tx/'drain-refusal.json';reason=classify_reason(read_exact(reason_path,0,0o400,16384) if os.path.lexists(reason_path) else None)
    x=host.context();require(x['identity']==p['priorIdentity'],'independent-diagnose-runtime')
    host.source(x)
    top=x['top'];require(sha(canonical(top))==p['priorIdentity']['topologySha256'] and set(top['roles'])=={'node','writer','peer','peer-tunnel','writer-tunnel','native-reader','postgres','transactor'},'independent-diagnose-topology')
    states={}
    for role,item in top['roles'].items():
        d=host.docker.inspect('container',item['id']);s=d['State']
        require(d['Id']==item['id'] and d['Image']==item['image_id'] and type(s['Running']) is bool and type(s['Pid']) is int,'independent-diagnose-holder')
        states[role]={'id':d['Id'],'image':d['Image'],'running':s['Running'],'pid':s['Pid']}
    s=host.service();classification='unknown';controller='unknown';writer='unknown';node='unknown';drain=None;checkpoint=None
    if s['ActiveState']=='inactive':
        controller='unloaded' if not s.get('ExecStart') else 'inactive'
        require(host.verify_frozen(x)=={k:top['roles'][k]['id'] for k in ('node','writer','writer-tunnel','peer','peer-tunnel','native-reader')},'independent-diagnose-frozen')
        require(all(not states[k]['running'] for k in ('node','writer','writer-tunnel','peer','peer-tunnel','native-reader')) and all(states[k]['running'] for k in ('postgres','transactor')),'independent-diagnose-stopped')
        dp=tx/'drain';di=decode(read_exact(dp/'intent.json',0,0o400,65536));dr=decode(read_exact(dp/'drain.json',0,0o400,65536))
        require({q.name for q in dp.iterdir()}=={'intent.json','topology.json','drain.json'} and read_exact(dp/'topology.json',0,0o400,1024*1024)==canonical(top) and di['planSha256']==p['planSha256'] and di['claimSha256']==x['identity']['claimSha256'] and di['enrollmentSha256']==x['identity']['enrollmentSha256'] and di['topologySha256']==x['identity']['topologySha256'] and di['releaseAuthority'] is False and read_exact(x['stage']/'REVOKED',0,0o400,4096)==b'authorized root lifecycle maintenance\n','independent-diagnose-drain')
        require(fields(dr,{'phase','activeReads','activeWrites','admittedWrites','completedWrites','failedWrites'}) and dr['phase']=='frozen','independent-diagnose-counters')
        drain={k:v for k,v in dr.items() if k!='phase'};writer='frozen';node='quiescent';classification='same-holder-frozen'
    elif s['ActiveState']=='active':
        controller='active'
        live=host.heartbeat()
        require(live['identity']==x['identity'] and live['ready'] is True and live['writerOpen'] is True and live['sourceRetired'] is True and live['databases']==plan['checkpoint']['databases'] and all(live['checkpointBasis'][k]>=plan['checkpoint']['basis'][k] for k in ('pokemon','platform')),'independent-diagnose-ready')
        writer='open';node='ready';classification='prior-ready';checkpoint=sha(canonical(plan['checkpoint']))
    # Independently re-read topology/claim and holder identity after observation.
    current=host.context()
    require(current['identity']==x['identity'] and current['claim']==x['claim'] and current['top']==top and host.service()==s,'independent-diagnose-drift')
    for role,item in top['roles'].items():
        d=host.docker.inspect('container',item['id']);z=d['State']
        require(states[role]=={'id':d['Id'],'image':d['Image'],'running':z['Running'],'pid':z['Pid']},'independent-diagnose-holder-drift')
    return {'classification':classification,'controller':controller,'sourceRetired':True,'exactHolders':True,'writerPhase':writer,'nodePhase':node,'drain':drain,'checkpointSha256':checkpoint,'physicalEvidenceSha256':sha(canonical({'identity':x['identity'],'states':states,'classification':classification,'controller':controller,'drain':drain,'checkpointSha256':checkpoint,'releaseAuthority':False})),'diagnosticCode':reason,'releaseAuthority':False}
