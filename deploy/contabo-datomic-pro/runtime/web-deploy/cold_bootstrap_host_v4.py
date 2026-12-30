"""Read only the exact completed, owner-run cold recovery.  No process start,
no file writes, no new authority.  Compare historical parent against the
actual new boot before constructing the narrow proposed host configuration."""
import pathlib,os,re,json
from datetime import datetime
from plan_contract import canonical,decode,fields,require,sha,HEX64,matches
from lifecycle_v2 import checkpoint
from prior_restore_activation_v2 import exact
from prior_restore_reconciliation_v2 import signed
from cold_bootstrap_evidence_v4 import PROTOCOL,KIND,identity_transition,topology_transition,validate

RECOVERY='prior-0245-all-stopped-recovery-v1'
RECEIPTS={'storageReceiptSha256':'storage.complete','nativeCheckpointReceiptSha256':'native-checkpoint.json','readmitReceiptSha256':'readmitted.json','frozenReceiptSha256':'start-frozen.complete','releaseReceiptSha256':'release.complete','telemetryRepinReceiptSha256':'telemetry-repin/complete.json'}

def archived_node_marker(raw):
    """Strict decoder for the historical Node maintenance gate only.
    The deployed a6-maintenance.cjs performs fs.writeFileSync(JSON.stringify(
    next)); its ordinary enter path inserts phase, startedAt, quiescentAt.
    The protected prior release proof archived those original bytes. Never
    rewrite the file or apply this compatibility rule to any other receipt.
    """
    require(type(raw) is bytes and 0<len(raw)<=1024,"cold-legacy-node-marker-size")
    def unique(pairs):
        d={}
        for k,v in pairs:
            require(k not in d,"cold-legacy-node-marker-duplicate");d[k]=v
        return d
    try:
        b=json.loads(raw.decode("ascii"),object_pairs_hook=unique,parse_constant=lambda _:None)
    except (UnicodeError,ValueError):
        require(False,"cold-legacy-node-marker-json")
    require(fields(b,{"phase","startedAt","quiescentAt"}) and b["phase"]=="quiescent","cold-legacy-node-marker-fields")
    for k in ("startedAt","quiescentAt"):
        v=b[k]
        require(type(v) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z",v),"cold-legacy-node-marker-time")
        try:datetime.fromisoformat(v.replace("Z","+00:00"))
        except ValueError:require(False,"cold-legacy-node-marker-time")
    expected={k:b[k] for k in ("phase","startedAt","quiescentAt")}
    require(raw==json.dumps(expected,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii"),"cold-legacy-node-marker-encoding")
    return b

def decode_receipt(name,raw):
    # Exact historical Node JSON insertion order is the sole exception.
    # Strict canonical receipt decoding remains unchanged everywhere else.
    try:
        return archived_node_marker(raw) if name=="original-before" else decode(raw)
    except ValueError as e:
        require(False,"cold-receipt-decode-"+name.replace("/","-").replace(".","-"))

def validate_receipts(raw,old,new,oldtop,newtop,root_receipt):
    """Pure structural check of immutable cold journal records; all raw bytes
    must come from independently pinned root-owned local files."""
    d={k:decode_receipt(k,v) for k,v in raw.items() if k not in {'old-release-marker.json','original-pins'}}
    a=d['intent.json'];s=d['storage.complete'];readmit=d['readmitted.json'];n=d['native-checkpoint.json'];freeze=d['start-frozen.complete'];release=d['release.complete'];telemetry=d['telemetry-repin/complete.json'];record=d['recovery-statement.json']
    identity_transition(old,new);top=topology_transition(oldtop,newtop,old,new)
    require(a['priorIdentity']==old and a['oldTopologySha256']==old['topologySha256'] and a['provisionalTopologySha256']==new['topologySha256'] and a['sameBoot'] is False and matches(HEX64,a['continuitySha256']) and a['releaseAuthority'] is False,'cold-evidence-intent')
    require(fields(s,{'sourceRetired','sameBoot','provisionalTopologySha256','preparedContinuitySha256','releaseAuthority'}) and s['sourceRetired'] is True and s['sameBoot'] is False and s['provisionalTopologySha256']==new['topologySha256'] and matches(HEX64,s['preparedContinuitySha256']) and s['releaseAuthority'] is False,'cold-evidence-storage')
    for role in ('postgres','transactor'):
        r=d[role+'-start.complete'];i=d[role+'-start.intent'];cid=oldtop['roles'][role]['id']
        require(i=={'holderId':cid,'releaseAuthority':False} and r['holderId']==cid and matches(HEX64,r['continuitySha256']) and r['releaseAuthority'] is False,'cold-evidence-storage-holder')
        if role=='transactor':require(r['continuitySha256']==s['preparedContinuitySha256'],'cold-evidence-storage-tail')
    checkpoint(n['checkpoint'])
    floors=d['native-floors.json'];require(n['releaseAuthority'] is False and matches(HEX64,n['receiptSha256']) and floors['releaseAuthority'] is False and type(floors['oldObserverResponsePresent']) is bool and fields(floors['basis'],{'pokemon','platform'}) and all(type(floors['basis'][k]) is int and 0<floors['basis'][k]<=n['checkpoint']['basis'][k] for k in floors['basis']),'cold-evidence-native-floor')
    require(readmit['status']=='PRIOR_0245_COLD_READMITTED_NO_RELEASE' and readmit['oldClaimSha256']==old['claimSha256'] and readmit['newClaimSha256']==new['claimSha256'] and readmit['oldTopologySha256']==old['topologySha256'] and readmit['topologySha256']==new['topologySha256'] and readmit['enrollmentSha256']==new['enrollmentSha256'] and readmit['checkpoint']==n['checkpoint'] and readmit['releaseAuthority'] is False and re.fullmatch('release-[a-f0-9]{64}',readmit['stage']) is not None and all(matches(HEX64,readmit[k]) for k in ('startSha256','releaseProofSha256')),'cold-evidence-readmitted')
    require(record=={'operation':'restore-prior-after-host-reboot','previousRootReceiptSha256':root_receipt,'oldIdentity':old,'newClaimSha256':new['claimSha256'],'newTopologySha256':new['topologySha256'],'checkpoint':n['checkpoint'],'releaseAuthority':False} and readmit['stage']=='release-'+sha(canonical(record)),'cold-evidence-stage-binding')
    require(freeze['enrollmentSha256']==new['enrollmentSha256'] and freeze['releaseAuthority'] is False and matches(HEX64,freeze['logSha256']),'cold-evidence-frozen')
    require(release['status']=='PRIOR_0245_WHATSAPP_READY_NO_CANDIDATE' and release['enrollmentSha256']==new['enrollmentSha256'] and release['previousRootReceiptSha256']==root_receipt and release['releaseAuthority'] is False and all(matches(HEX64,release[k]) for k in ('freshProofSha256','releaseLogSha256')),'cold-evidence-release')
    pins={'node':oldtop['roles']['node']['id'],'nodeImage':oldtop['roles']['node']['image_id']};pins.update({k:old[k] for k in ('claimSha256','enrollmentSha256','topologySha256')})
    np={**pins,**{k:new[k] for k in ('claimSha256','enrollmentSha256','topologySha256')}}
    require(telemetry['status']=='PRIOR_0245_TELEMETRY_RECOVERED' and telemetry['previousRootReceiptSha256']==root_receipt and telemetry['new']==np and telemetry['timerActive'] is True and telemetry['releaseAuthority'] is False and all(matches(HEX64,telemetry[k]) for k in ('exporterSha256','schemaSha256')),'cold-evidence-telemetry')
    require(decode(raw['old-release-marker.json'])=={'claimSha256':old['claimSha256'],'topologySha256':old['topologySha256'],'releaseAuthority':True},'cold-evidence-old-release')
    return d,top

def observe(base,old_host,old_profile,old_h,parent,stable,*,root_dir=pathlib.Path('/opt/odisseu-contabo-production'),telemetry_dir=pathlib.Path('/opt/odisseu-site-telemetry-v1'),uid=0):
    """ Return new verified Host/config/current and only public digest evidence.
    Existing old Host is used for immutable config and claim verification; no
    attempt to run its live probe against the changed boot identity."""
    base=pathlib.Path(base);a=base/RECOVERY;old=parent['current'];cfg=decode(old_host)
    require(cfg['initial']==old and parent['profileSha256']==sha(old_profile),'cold-observe-old-host')
    names=set(RECEIPTS.values())|{'intent.json','postgres-start.intent','postgres-start.complete','transactor-start.intent','transactor-start.complete','native-floors.json','recovery-statement.json','old-topology.json','original-topology','old-claim.json','new-claim.json','original-enrollment','original-attempt','original-before','original-pins','old-release-marker.json'}
    raw={n:exact(a/n,uid,0o444 if n in ('old-release-marker.json','original-pins') else 0o400,1024*1024) for n in names}
    oldtop=decode(raw['old-topology.json']);newtop=decode(exact(root_dir/'topology.json',uid,0o400,1024*1024));readmit=decode(raw['readmitted.json']);new={**old,**{k:readmit['newClaimSha256' if k=='claimSha256' else k] for k in ('claimSha256','topologySha256','enrollmentSha256')}}
    d,top=validate_receipts(raw,old,new,oldtop,newtop,parent['rootReceiptSha256'])
    require(raw['original-topology']==raw['old-topology.json'] and sha(raw['original-enrollment'])==old['enrollmentSha256'] and d['original-attempt']=={'claimSha256':old['claimSha256'],'topologySha256':old['topologySha256'],'sourceFrozen':True} and d['original-before']['phase']=='quiescent','cold-observe-old-authority')
    oldclaim=d['old-claim.json'];newclaim=d['new-claim.json'];require(oldclaim['sha256']==old['claimSha256'] and newclaim['sha256']==new['claimSha256'] and old_h.c.witness_pins(oldclaim)['topology-sha256']==old['topologySha256'] and old_h.c.witness_pins(newclaim)['topology-sha256']==new['topologySha256'] and old_h.c.read_root_claim()==newclaim,'cold-observe-new-claim')
    changes={'host_boot_id','topology_sha256','instance_id','lease_id'};require(set(oldclaim['claim'])==set(newclaim['claim']) and all(oldclaim['claim'][k]==newclaim['claim'][k] for k in oldclaim['claim'] if k not in changes) and all(oldclaim['claim'][k]!=newclaim['claim'][k] for k in changes),'cold-observe-claim-change')
    archived=old_h.c.ROOT_JOURNAL.with_name(old_h.c.ROOT_JOURNAL.name+'-retired-'+old['claimSha256']);require(sha(exact(archived/old_h.c.FILE,uid,0o600))==old['claimSha256'],'cold-observe-retired-claim')
    oldstage=root_dir/'cutover'/cfg['initialStage'];require(exact(oldstage/'REVOKED',uid,0o400)==b'authorized root lifecycle maintenance\n','cold-observe-revocation')
    from claim_promotion_v2 import pin_edn
    require(raw['original-pins']==pin_edn(old_h.c.witness_pins(oldclaim)) and exact(root_dir/'witness-public'/'pins.edn',uid,0o444)==pin_edn(old_h.c.witness_pins(newclaim)),'cold-observe-witness-pins')
    require(sha(exact(root_dir/'cutover'/'enrollment.json',uid,0o400))==new['enrollmentSha256'],'cold-observe-enrollment')
    n=d['native-checkpoint.json'];cache=decode(exact(base/'native-cache.json',uid,0o400))
    require(cache['receiptSha256']==n['receiptSha256'] and matches(HEX64,cache['nonce']),'cold-observe-native-cache')
    native=exact(base/'native-observations'/cache['nonce']/('native-source-'+cache['nonce']+'.json'),uid,0o400,32768)
    native_body=decode(native);require(sha(native)==n['receiptSha256'] and native_body['checkpoint']==n['checkpoint'] and native_body['status']=='NATIVE_SOURCE_CHECKPOINT_VERIFIED_NO_RELEASE' and native_body['releaseAuthority'] is False,'cold-observe-native-proof')
    from native_checkpoint_v2 import observation_checkpoint,native_id_sha
    observations=native_body['observations']
    require(observation_checkpoint(observations)==n['checkpoint'] and n['checkpoint']['databases']=={k:native_id_sha(newclaim['claim'][k+'_db_id']) for k in ('pokemon','platform')} and sha(canonical({k:r['schema'] for k,r in observations.items()}))==new['schemaSha256'],'cold-observe-native-identity-schema')
    require(sha(exact(a/'start-frozen.log',uid,0o600,2*1024*1024))==d['start-frozen.complete']['logSha256'] and sha(exact(a/'fresh-release-proof.log',uid,0o600,2*1024*1024))==d['release.complete']['freshProofSha256'] and sha(exact(a/'prior-release.log',uid,0o600,2*1024*1024))==d['release.complete']['releaseLogSha256'],'cold-observe-phase-logs')
    require(re.search(rb'^ODISSEU_CONTABO_WHATSAPP_READY$',exact(a/'prior-release.log',uid,0o600,2*1024*1024),re.M) is not None and re.search(rb'^NODE_SUCCESSOR_FROZEN_RELEASE_GUARD_PASS_NO_RELEASE [1-9][0-9]*$',exact(a/'start-frozen.log',uid,0o600,2*1024*1024),re.M) is not None,'cold-observe-required-markers')
    stage=root_dir/'cutover'/readmit['stage'];require(sha(exact(stage/'start-frozen.py',uid,0o400))==readmit['startSha256'] and sha(exact(stage/'prove-release.py',uid,0o400))==readmit['releaseProofSha256'],'cold-observe-stage-code')
    t=d['telemetry-repin/complete.json'];require(t['schemaSha256']==cfg['telemetrySchemaSha256'] and sha(exact(a/'telemetry-repin'/'exporter.py',uid,0o400,1024*1024))==cfg['initialExporterSha256'] and sha(exact(telemetry_dir/'exporter.py',uid,0o600,1024*1024))==t['exporterSha256'],'cold-observe-exporter')
    nc={**cfg,'initial':new,'initialStage':readmit['stage'],'initialStatus':'NODE_SUCCESSOR_READMITTED_NO_RELEASE','initialExporterSha256':t['exporterSha256']}
    h=type(old_h)(base,decode(old_profile),nc);anchor={**parent,'current':new};physical,live=stable(h,anchor)
    require(live['identity']==new and live['ready'] is True and live['writerOpen'] is True and live['sourceRetired'] is True,'cold-observe-actual-ready')
    body={'protocol':PROTOCOL,'kind':KIND,'oldProfileSha256':parent['profileSha256'],'parentRootReceiptSha256':parent['rootReceiptSha256'],'parentActivationCompleteSha256':parent['activationCompleteSha256'],'oldPriorIdentity':old,'newPriorIdentity':new,**top,**{k:sha(raw[n]) for k,n in RECEIPTS.items()},'checkpointBasis':n['checkpoint']['basis'],'sourceRetired':True,'writerOpen':True,'whatsappReady':True,'releaseAuthority':False}
    return validate(body),h,canonical(nc),anchor,physical,live,raw['old-topology.json'],canonical(newtop)
