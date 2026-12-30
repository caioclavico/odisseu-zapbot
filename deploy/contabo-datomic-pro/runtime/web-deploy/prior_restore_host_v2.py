"""Read-only host evidence adapter for prior-restore reconciliation.
Not installed or wired; no commands other than fixed status/inspection probes.
No new claim, writer mutation, permission, timer changes or archive rotation.
"""
from pathlib import Path
import os,re
from plan_contract import canonical,decode,require,sha,matches,HEX64,TICKET
from preparation_bridge import read_exact,directory
from root_node_controls_v2 import HostPins,LinuxOps,exact_exec_start
from lifecycle_v2 import covers
def module_from(path,digest,name):
    import types
    raw=read(path,limit=1024*1024);require(sha(raw)==digest,'prior-recovery-code')
    m=types.ModuleType(name);m.__file__=str(path);exec(compile(raw,str(path),'exec'),m.__dict__);return m

BASE=Path('/opt/odisseu-contabo-sealed-release-v2')
ROOT=Path('/opt/odisseu-contabo-production')
CUT=ROOT/'cutover'
RECOVERY=BASE/'prior-0245-drain-recovery'
SECOND=BASE/'prior-0245-fence-recovery-2'
TELEMETRY=Path('/opt/odisseu-site-telemetry-v1')
TIMERS=('odisseu-release-v2-root.timer','odisseu-release-v2-transport.timer')
SERVICES=('odisseu-release-v2-root.service','odisseu-release-v2-transport.service')

def read(p,mode=0o400,limit=65536):
    require(p.resolve()==p,'prior-recovery-path')
    return read_exact(p,0,mode,limit)
def value(p,mode=0o400,limit=65536):
    return decode(read(p,mode,limit),limit)

def require_idle(h):
    for u in TIMERS+SERVICES:
        raw=h.call(['/usr/bin/systemctl','show',u,'-p','ActiveState','-p','SubState','-p','MainPID']).decode('ascii')
        row=dict(x.split('=',1) for x in raw.splitlines())
        if u in TIMERS:
            require(row['ActiveState']=='inactive' and row['SubState']=='dead','prior-recovery-timer-active')
        else:
            require(row['MainPID']=='0' and (row['ActiveState'],row['SubState']) in {('inactive','dead'),('failed','failed')},'prior-recovery-service-active')
    return True

def recovery_bytes_at(folder):
    directory(folder,0,0o700)
    path={k:folder/(k+'.json') for k in ('failed-active','failed-plan','intent','readmitted','native-checkpoint','old-topology','old-claim','new-claim')}
    path.update({'release.complete':folder/'release.complete','telemetry-complete':folder/'telemetry-repin'/'complete.json'})
    return {k:read(v) for k,v in path.items()}

def recovery_bytes():
    first=recovery_bytes_at(RECOVERY)
    if os.path.lexists(SECOND):
        return {**first,**{'second/'+k:v for k,v in recovery_bytes_at(SECOND).items()}}
    return first

def verify_recovery_chain(h,r,failed,plan):
    # The first recovery and original failed release remain immutable. A
    # mechanical fence can force a second fresh same-holder authority. It
    # explicitly revokes the first stage and archives its exact old markers.
    if os.path.lexists(SECOND):
        from claim_promotion_v2 import pin_edn
        first_ad=r['readmitted'];first=r;second={k.removeprefix('second/'):v for k,v in r.items() if k.startswith('second/')}
        require(second['failed-active']==failed and second['failed-plan']==plan and second['old-topology']==r['old-topology']
            and second['old-claim']==r['new-claim'],'prior-recovery-second-ledger')
        require(read(CUT/first_ad['stage']/'REVOKED')==b'authorized root lifecycle maintenance\n'
            and read(SECOND/'old-revoked-marker')==b'authorized root lifecycle maintenance\n','prior-recovery-second-revocation')
        require(value(SECOND/'original-release',0o444)=={'claimSha256':first_ad['newClaimSha256'],'topologySha256':first_ad['topologySha256'],'releaseAuthority':True}
            and value(SECOND/'original-attempt')=={'claimSha256':first_ad['newClaimSha256'],'topologySha256':first_ad['topologySha256'],'sourceFrozen':True}
            and sha(read(SECOND/'original-enrollment'))==first_ad['enrollmentSha256']
            and read(SECOND/'original-pins',0o444)==pin_edn(h.c.witness_pins(first['new-claim'])),'prior-recovery-second-archive')
        require(sha(read(SECOND/'prior-release.log',0o600,2*1024*1024))==second['release.complete']['releaseLogSha256']
            and sha(read(SECOND/'fresh-release-proof.log',0o600,2*1024*1024))==second['release.complete']['freshProofSha256']
            and covers(second['native-checkpoint']['checkpoint'],first['native-checkpoint']['checkpoint']),'prior-recovery-second-proof')
        return second
    return r

def evidence(h,epoch_root=BASE):
    """Caller holds old V2 journal lock, verifies code profile independently.
    Deliberately do not use old admitted_host.context() or bless legacy genesis.
    h is the validated installed Host instance with unchanged trusted host code.
    """
    epoch_root=Path(epoch_root)
    require(epoch_root==BASE or (epoch_root.name=='old-epoch' and epoch_root.parent.parent==BASE and
        re.fullmatch('prior-recovery-stage-[a-f0-9]{48}',epoch_root.parent.name)),'prior-recovery-epoch-path')
    directory(epoch_root,0,0o700)
    require_idle(h);h.check_code()
    raw=recovery_bytes();r={k:decode(v,65536) for k,v in raw.items()}
    failed=r['failed-active'];plan=r['failed-plan'];ad=r['readmitted'];prior=plan['current']
    from lifecycle_proofs_v2 import RootProofs
    from canonical_lineage_v2 import lineage
    require(prior==h.cfg['initial'] and matches(HEX64,h.profile['priorLegacyReceiptSha256']) and
        RootProofs(epoch_root/'candidates'/plan['sourceSha']).verify(plan),'prior-recovery-old-plan-proofs')
    terminal,_,wrapper=lineage(h.profile['priorLegacyReceiptSha256'])
    require(wrapper is not None and terminal['state']=='complete' and terminal['phase']=='completed'
        and (terminal['sourceSha'],terminal['version'])==(prior['revision'],prior['version'])
        and wrapper['current']=={'node':r['old-topology']['roles']['node']['id'],'version':prior['version'],
            'nodeImage':prior['images']['node'],'writerImage':prior['images']['writer'],'enrollmentSha256':prior['enrollmentSha256'],
            'claimSha256':prior['claimSha256'],'topologySha256':prior['topologySha256']},'prior-recovery-old-legacy-terminal')
    require(read(epoch_root/'journal'/'active.json',0o600)==raw['failed-active'] and
        matches(HEX64,failed['planSha256']) and read(epoch_root/'plans'/(failed['planSha256']+'.json'))==raw['failed-plan'],
        'prior-recovery-original-failure')
    tx=epoch_root/'transactions'/failed['planSha256'];phases=tx/failed['planSha256']
    for receipt in failed['receipts']:
        require(receipt['phase'] in ('preflight','backup_verified') and sha(read(phases/(receipt['phase']+'.json')))==receipt['sha256'],'prior-recovery-phase-pin')
    dr=value(tx/'drain'/'drain.json');intent=value(tx/'drain'/'intent.json')
    require(set(p.name for p in (tx/'drain').iterdir())=={'intent.json','topology.json','drain.json'}
        and dr['phase']=='frozen' and dr['activeReads']==dr['activeWrites']==dr['failedWrites']==0
        and dr['admittedWrites']==dr['completedWrites'] and intent['planSha256']==failed['planSha256']
        and intent['claimSha256']==prior['claimSha256'] and intent['enrollmentSha256']==prior['enrollmentSha256']
        and intent['topologySha256']==prior['topologySha256'] and intent['releaseAuthority'] is False
        and read(tx/'drain'/'topology.json')==raw['old-topology'] and not os.path.lexists(phases/'writer_drained.json')
        and not any(os.path.lexists(tx/n) for n in ('staged','promotion','repin')), 'prior-recovery-drain-pin')
    require(read(RECOVERY/'prior-release.log',0o600,2*1024*1024) and
        sha(read(RECOVERY/'prior-release.log',0o600,2*1024*1024))==r['release.complete']['releaseLogSha256']
        and sha(read(RECOVERY/'fresh-release-proof.log',0o600,2*1024*1024))==r['release.complete']['freshProofSha256']
        and read(RECOVERY/'old-revoked-marker')==b'authorized root lifecycle maintenance\n','prior-recovery-release-proof-pin')
    oldstage=CUT/h.cfg['initialStage'];require(read(oldstage/'REVOKED')==read(RECOVERY/'old-revoked-marker'),'prior-recovery-prior-revocation')
    r=verify_recovery_chain(h,r,failed,plan);ad=r['readmitted']
    top=value(ROOT/'topology.json');en=value(CUT/'enrollment.json');claim=h.c.read_root_claim();pins=h.c.witness_pins(claim)
    require(canonical(top)==raw['old-topology'] and sha(canonical(top))==ad['topologySha256']==prior['topologySha256']
        and sha(canonical(en))==ad['enrollmentSha256'] and claim==r['new-claim'] and en['claimSha256']==ad['newClaimSha256']
        and en['topologySha256']==ad['topologySha256'] and en['releaseAuthority'] is False and
        re.fullmatch('release-[a-f0-9]{64}',ad['stage']),'prior-recovery-current-pins')
    stage=CUT/ad['stage'];rec=value(stage/'readmission.json');seal=value(stage/'seal.json');ret=value(stage/'retirement.json')
    require(rec['enrollmentSha256']==ad['enrollmentSha256'] and seal['claimSha256']==claim['sha256']
        and seal['controllerSha256']==rec['controllerSha256'] and seal['retirementSha256']==rec['retirementSha256']==sha(canonical(ret))
        and rec['releaseProofSha256']==ad['releaseProofSha256'] and not os.path.lexists(stage/'REVOKED'),'prior-recovery-current-stage')
    steady=module_from(stage/'controller.py',rec['controllerSha256'],'prior_recovery_steady')
    proof=module_from(stage/'prove-release.py',rec['releaseProofSha256'],'prior_recovery_proof')
    steady.require_code();steady.historical_closure(h.h,pins,ret);h.source({'steady':steady})
    exp=r['telemetry-complete'];cfg=value(TELEMETRY/'enrollment.json',0o600)
    require(sha(read(TELEMETRY/'exporter.py',0o600,1024*1024))==exp['exporterSha256']
        and cfg['enrollmentSha256']==ad['enrollmentSha256'] and cfg['schemaSha256']==exp['schemaSha256']==h.cfg['telemetrySchemaSha256']
        and sha(read(TELEMETRY/'schema.json',0o600,1024*1024))==exp['schemaSha256'],'prior-recovery-exporter-pin')
    current={**prior,'enrollmentSha256':ad['enrollmentSha256'],'claimSha256':ad['newClaimSha256']}
    hp=HostPins(h.cfg['hostSha256'],current['enrollmentSha256'],current['claimSha256'],current['topologySha256'],
        stage.name,rec['controllerSha256'],rec['releaseProofSha256'],exp['exporterSha256'],exp['schemaSha256'])
    svc=h.service();require(svc['ActiveState']=='active' and svc['Result']=='success'
        and int(svc['MainPID'])>0 and exact_exec_start(svc['ExecStart'],hp)==stage/'controller.py'
        and h.t.verify_local_preflight(top,'active')['status']=='TOPOLOGY_VERIFIED_NO_AUTHORITY','prior-recovery-running-topology')
    holders={}
    for role,item in top['roles'].items():
        x=h.docker.inspect('container',item['id']);require(x['Id']==item['id'] and x['Image']==item['image_id']
            and x['State']['Running'] is True and x['State']['Pid']>0,'prior-recovery-holder-active')
        holders[role]={'id':x['Id'],'image':x['Image'],'pid':x['State']['Pid']}
    require(set(holders)=={'node','writer','writer-tunnel','peer','peer-tunnel','native-reader','postgres','transactor'},'prior-recovery-eight-holders')
    ops=LinuxOps(hp,holders['writer']['id'])
    require(ops.writer_http(holders['writer']['pid'],'status')['phase']=='open'
        and proof.http(holders['node']['pid'],'node')=={'status':'ok','whatsapp':'READY','chromium':True}
        and ops.status('odisseu-site-telemetry-export.timer')=='active'
        and value(ROOT/'node-release'/'release.json',0o444)=={'claimSha256':current['claimSha256'],'topologySha256':current['topologySha256'],'releaseAuthority':True}
        and matches(HEX64,proof.frame(pins,top,ret['bases'])),'prior-recovery-live-ready')
    x={'pins':pins,'claim':claim,'retirement':ret}
    bases,frame=h.signed_bases(x);cp=ad['checkpoint']
    native=h.cached_checkpoint(x,bases,frame,exact=False)
    require(native is not None and native['checkpoint']==cp and native['receiptSha256']==r['native-checkpoint']['receiptSha256']
        and covers(cp,plan['checkpoint']) and all(bases[k]>=cp['basis'][k] for k in bases),'prior-recovery-current-bases')
    require_idle(h)
    require(h.service()==svc and h.c.read_root_claim()==claim and value(CUT/'enrollment.json')==en,'prior-recovery-identity-drift')
    # Stable fingerprint deliberately excludes changing witness sequence/basis/counters:
    # freshness and coverage have just been independently reverified.
    digest=sha(canonical({'current':current,'holders':holders,'controllerPid':int(svc['MainPID']),
     'controllerSha256':hp.controller_sha,'releaseProofSha256':hp.release_proof_sha,'exporterSha256':exp['exporterSha256'],
     'releaseMarkerSha256':sha(read(ROOT/'node-release'/'release.json',0o444)),'recoveryEvidenceSha256':sha(canonical({k:sha(v) for k,v in raw.items()})),
     'releaseAuthority':False}))
    live={'identity':current,'node':holders['node']['id'],'checkpoint':cp,
      'nativeLive':{'kind':'signed-witness','databases':cp['databases'],'basis':bases,'evidenceSha256':frame},
      'ready':True,'writerOpen':True,'sourceRetired':True}
    return plan,raw,live,digest
