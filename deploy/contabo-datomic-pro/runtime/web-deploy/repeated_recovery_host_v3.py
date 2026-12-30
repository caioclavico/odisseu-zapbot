"""Read-only V3 host adapter. All ledger paths fixed/root-owned; never from Site."""
from prior_restore_host_v2 import *
from repeated_recovery_v3 import recovery_digest,MAX_LINKS

def evidence(h,parent,epoch_root=BASE,normal_lineage=None):
    epoch_root=Path(epoch_root)
    require(epoch_root==BASE or (epoch_root.name=='old-epoch' and epoch_root.parent.parent==BASE and re.fullmatch('prior-recovery-stage-[a-f0-9]{48}',epoch_root.parent.name)),'repeat-host-epoch')
    directory(epoch_root,0,0o700);require_idle(h);h.check_code()
    failed=value(epoch_root/'journal'/'active.json',0o600)
    plan=value(epoch_root/'plans'/(failed['planSha256']+'.json'))
    prior=plan['current'];require(parent['current']==h.cfg['initial'] and prior==(normal_lineage['current'] if normal_lineage is not None else parent['current']) and plan['profileSha256']==parent['profileSha256'],'repeat-host-parent')
    from lifecycle_proofs_v2 import RootProofs
    require(RootProofs(epoch_root/'candidates'/plan['sourceSha']).verify(plan),'repeat-host-proofs')
    # First V3 migration recognizes exact prior recovery directory. Future
    # root-created per-failure ledgers use a fixed name plus sequence 1..8.
    legacy=BASE/'prior-0245-post-0246-drain-recovery'
    folders=[]
    if os.path.lexists(legacy) and value(legacy/'failed-active.json')==failed:folders.append(legacy)
    for n in range(1,MAX_LINKS+1):
        path=BASE/('prior-restore-'+failed['planSha256']+'-'+str(n))
        if os.path.lexists(path):
            require(n==len(folders)+1,'repeat-host-ledger-gap');folders.append(path)
    require(1<=len(folders)<=MAX_LINKS,'repeat-host-ledgers')
    require(not any(x.name not in {p.name for p in folders} for x in BASE.glob('prior-restore-'+failed['planSha256']+'-*')),'repeat-host-unknown-ledger')
    tx=epoch_root/'transactions'/failed['planSha256'];phases=tx/failed['planSha256']
    for receipt in failed['receipts']:
        require(receipt['phase'] in ('preflight','backup_verified') and sha(read(phases/(receipt['phase']+'.json')))==receipt['sha256'],'repeat-host-phase')
    dr=value(tx/'drain'/'drain.json');intent=value(tx/'drain'/'intent.json')
    require({p.name for p in (tx/'drain').iterdir()} in ({'intent.json','topology.json','drain.json'},{'intent.json','topology.json','drain.json','drain-refusal.json'}) and dr['phase']=='frozen' and dr['activeReads']==dr['activeWrites']==dr['failedWrites']==0 and type(dr['admittedWrites']) is int and dr['admittedWrites']==dr['completedWrites'] and intent['planSha256']==failed['planSha256'] and intent['claimSha256']==prior['claimSha256'] and intent['enrollmentSha256']==prior['enrollmentSha256'] and intent['topologySha256']==prior['topologySha256'] and intent['releaseAuthority'] is False and not os.path.lexists(phases/'writer_drained.json') and not any(os.path.lexists(tx/n) for n in ('staged','promotion','repin')),'repeat-host-drain')
    links=[];oldstage=normal_lineage['lastStage'] if normal_lineage is not None else h.cfg['initialStage'];old=prior;last_export=normal_lineage['lastExporterSha256'] if normal_lineage is not None else h.cfg['initialExporterSha256']
    from claim_promotion_v2 import pin_edn
    for folder in folders:
        raw=recovery_bytes_at(folder);r={k:decode(v,65536) for k,v in raw.items()}
        require(r['failed-active']==failed and r['failed-plan']==plan and r['intent']['oldIdentity']==old and raw['old-topology']==read(tx/'drain'/'topology.json'),'repeat-host-link')
        ad=r['readmitted']
        require(read(CUT/oldstage/'REVOKED')==read(folder/'old-revoked-marker')==b'authorized root lifecycle maintenance\n','repeat-host-revocation')
        require(value(folder/'original-release',0o444)=={'claimSha256':old['claimSha256'],'topologySha256':old['topologySha256'],'releaseAuthority':True} and value(folder/'original-attempt')=={'claimSha256':old['claimSha256'],'topologySha256':old['topologySha256'],'sourceFrozen':True} and sha(read(folder/'original-enrollment'))==old['enrollmentSha256'] and read(folder/'original-pins',0o444)==pin_edn(h.c.witness_pins(r['old-claim'])),'repeat-host-original-markers')
        require(sha(read(folder/'prior-release.log',0o600,2*1024*1024))==r['release.complete']['releaseLogSha256'] and sha(read(folder/'fresh-release-proof.log',0o600,2*1024*1024))==r['release.complete']['freshProofSha256'],'repeat-host-proofs')
        require(sha(read(folder/'telemetry-repin'/'exporter.py',limit=1024*1024))==last_export,'repeat-host-old-exporter')
        last_export=r['telemetry-complete']['exporterSha256'];oldstage=ad['stage']
        old={**old,'claimSha256':ad['newClaimSha256'],'enrollmentSha256':ad['enrollmentSha256']};links.append(raw)
    top=value(ROOT/'topology.json');en=value(CUT/'enrollment.json');claim=h.c.read_root_claim();pins=h.c.witness_pins(claim)
    require(canonical(top)==links[0]['old-topology'] and sha(canonical(top))==ad['topologySha256']==prior['topologySha256']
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
     'releaseMarkerSha256':sha(read(ROOT/'node-release'/'release.json',0o444)),'recoveryEvidenceSha256':recovery_digest(links),
     'releaseAuthority':False}))
    live={'identity':current,'node':holders['node']['id'],'checkpoint':cp,
      'nativeLive':{'kind':'signed-witness','databases':cp['databases'],'basis':bases,'evidenceSha256':frame},
      'ready':True,'writerOpen':True,'sourceRetired':True}
    return plan,links,live,digest
