"""Read-only validation of the owner-run same-boot incident receipts.
This adapter never starts/stops a service, signs, modifies a receipt or
alters a claim. The separate cold implementation remains a different path."""
import os,pathlib,re
from plan_contract import canonical,decode,fields,require,sha,matches,HEX64
from lifecycle_v2 import covers,checkpoint
from prior_restore_activation_v2 import exact
from cold_bootstrap_host_v4 import archived_node_marker
from runtime_incident_evidence_v1 import PROTOCOL,KIND,continuity,topology,validate
RECOVERY='prior-0245-runtime-fence-same-boot-v1'
GUARDED_RECOVERY='prior-0245-guarded-runtime-fence-same-boot-v2'
OP='restore-prior-after-runtime-fence-same-boot'
RECEIPTS={'intentReceiptSha256':'intent.json','nativeCheckpointReceiptSha256':'native-checkpoint.json','readmitReceiptSha256':'readmitted.json','frozenReceiptSha256':'start-frozen.complete','releaseReceiptSha256':'release.complete','telemetryRepinReceiptSha256':'telemetry-repin/complete.json'}
RAW_NAMES=set(RECEIPTS.values())|{'recovery-statement.json','old-topology.json','old-claim.json','new-claim.json','original-enrollment','original-attempt','original-before','original-pins','original-release','rotate.intent','old-revoked-marker'}

def validate_receipts(raw,old,new,top,root_sha,profile,minimum_checkpoint):
    require(set(raw)==RAW_NAMES,'incident-receipt-inventory');continuity(old,new);tp=topology(top,top,old,new)
    d={k:decode(v) for k,v in raw.items() if k not in ('original-before','original-pins','old-revoked-marker')};archived_node_marker(raw['original-before'])
    require(d['intent.json']=={'operation':OP,'priorIdentity':old,'previousRootReceiptSha256':root_sha,'profileSha256':profile,'releaseAuthority':False},'incident-intent')
    n=d['native-checkpoint.json'];cp=checkpoint(n['checkpoint']);require(n['releaseAuthority'] is False and matches(HEX64,n['receiptSha256']) and covers(cp,minimum_checkpoint),'incident-native-floor')
    r=d['readmitted.json'];record={'operation':OP,'previousRootReceiptSha256':root_sha,'priorIdentity':old,'checkpoint':cp,'releaseAuthority':False}
    require(d['recovery-statement.json']==record and fields(r,{'status','previousRootReceiptSha256','stage','enrollmentSha256','oldClaimSha256','newClaimSha256','topologySha256','checkpoint','startSha256','releaseProofSha256','releaseAuthority'}) and r['status']=='PRIOR_0245_RUNTIME_FENCE_READMITTED_NO_RELEASE' and r['previousRootReceiptSha256']==root_sha and r['stage']=='release-'+sha(canonical(record)) and r['checkpoint']==cp and r['oldClaimSha256']==old['claimSha256'] and r['newClaimSha256']==new['claimSha256'] and r['enrollmentSha256']==new['enrollmentSha256'] and r['topologySha256']==old['topologySha256']==new['topologySha256'] and r['releaseAuthority'] is False and all(matches(HEX64,r[k]) for k in ('startSha256','releaseProofSha256')),'incident-readmission')
    require(d['rotate.intent']=={'oldClaimSha256':old['claimSha256'],'newClaimSha256':new['claimSha256'],'releaseAuthority':False} and sha(raw['original-enrollment'])==old['enrollmentSha256'] and d['original-release']=={'claimSha256':old['claimSha256'],'topologySha256':old['topologySha256'],'releaseAuthority':True} and d['original-attempt']=={'claimSha256':old['claimSha256'],'topologySha256':old['topologySha256'],'sourceFrozen':True} and raw['old-revoked-marker']==b'authorized root lifecycle maintenance\n','incident-old-authority')
    f=d['start-frozen.complete'];w=d['release.complete'];t=d['telemetry-repin/complete.json'];require(f['enrollmentSha256']==w['enrollmentSha256']==new['enrollmentSha256'] and f['releaseAuthority'] is False and w['releaseAuthority'] is False and w['status']=='PRIOR_0245_WHATSAPP_READY_NO_CANDIDATE' and w['previousRootReceiptSha256']==root_sha and all(matches(HEX64,v) for v in (f['logSha256'],w['releaseLogSha256'],w['freshProofSha256'])),'incident-frozen-release')
    pins={'node':top['roles']['node']['id'],'nodeImage':top['roles']['node']['image_id'],**{k:new[k] for k in ('claimSha256','enrollmentSha256','topologySha256')}}
    require(t['status']=='PRIOR_0245_TELEMETRY_RECOVERED' and t['new']==pins and t['previousRootReceiptSha256']==root_sha and t['timerActive'] is True and t['releaseAuthority'] is False and all(matches(HEX64,t[k]) for k in ('schemaSha256','exporterSha256')),'incident-telemetry')
    return d,tp

def observe(base,old_host,old_profile,old_h,parent,stable,minimum_checkpoint,*,root_dir=pathlib.Path('/opt/odisseu-contabo-production'),telemetry_dir=pathlib.Path('/opt/odisseu-site-telemetry-v1'),uid=0,recovery_name=RECOVERY):
    require(recovery_name in (RECOVERY,GUARDED_RECOVERY),'incident-recovery-name')
    base=pathlib.Path(base);a=base/recovery_name;old=parent['current'];cfg=decode(old_host)
    require(cfg['initial']==old and parent['profileSha256']==sha(old_profile),'incident-old-host')
    raw={n:exact(a/n,uid,0o444 if n in ('original-release','original-pins') else 0o400,1024*1024) for n in RAW_NAMES}
    top=decode(raw['old-topology.json']);require(raw['old-topology.json']==exact(root_dir/'topology.json',uid,0o400,1024*1024),'incident-live-topology')
    readmit=decode(raw['readmitted.json']);new={**old,'claimSha256':readmit['newClaimSha256'],'enrollmentSha256':readmit['enrollmentSha256']};d,tp=validate_receipts(raw,old,new,top,parent['rootReceiptSha256'],parent['profileSha256'],minimum_checkpoint)
    oldclaim=d['old-claim.json'];newclaim=d['new-claim.json'];require(oldclaim['sha256']==old['claimSha256'] and newclaim['sha256']==new['claimSha256'] and old_h.c.read_root_claim()==newclaim,'incident-claim-pins')
    changes={'instance_id','lease_id'};require(set(oldclaim['claim'])==set(newclaim['claim']) and all(oldclaim['claim'][k]==newclaim['claim'][k] for k in oldclaim['claim'] if k not in changes) and all(oldclaim['claim'][k]!=newclaim['claim'][k] for k in changes),'incident-claim-drift')
    archived=old_h.c.ROOT_JOURNAL.with_name(old_h.c.ROOT_JOURNAL.name+'-retired-'+old['claimSha256']);require(sha(exact(archived/old_h.c.FILE,uid,0o600))==old['claimSha256'],'incident-retired-claim')
    oldstage=root_dir/'cutover'/cfg['initialStage'];require(exact(oldstage/'REVOKED',uid,0o400)==raw['old-revoked-marker'],'incident-old-revoked')
    from claim_promotion_v2 import pin_edn
    require(raw['original-pins']==pin_edn(old_h.c.witness_pins(oldclaim)) and exact(root_dir/'witness-public'/'pins.edn',uid,0o444)==pin_edn(old_h.c.witness_pins(newclaim)) and sha(exact(root_dir/'cutover'/'enrollment.json',uid,0o400))==new['enrollmentSha256'],'incident-live-pins')
    n=d['native-checkpoint.json'];cache=decode(exact(base/'native-cache.json',uid,0o400));require(cache['receiptSha256']==n['receiptSha256'] and matches(HEX64,cache['nonce']),'incident-native-cache')
    native=exact(base/'native-observations'/cache['nonce']/('native-source-'+cache['nonce']+'.json'),uid,0o400,32768);nb=decode(native)
    require(sha(native)==n['receiptSha256'] and nb['checkpoint']==n['checkpoint'] and nb['status']=='NATIVE_SOURCE_CHECKPOINT_VERIFIED_NO_RELEASE' and nb['releaseAuthority'] is False,'incident-native-receipt')
    from native_checkpoint_v2 import observation_checkpoint,native_id_sha
    obs=nb['observations'];require(observation_checkpoint(obs)==n['checkpoint'] and n['checkpoint']['databases']=={k:native_id_sha(newclaim['claim'][k+'_db_id']) for k in ('pokemon','platform')} and sha(canonical({k:r['schema'] for k,r in obs.items()}))==new['schemaSha256'],'incident-native-identity')
    logs={k:exact(a/k,uid,0o600,2*1024*1024) for k in ('start-frozen.log','fresh-release-proof.log','prior-release.log')}
    require(sha(logs['start-frozen.log'])==d['start-frozen.complete']['logSha256'] and sha(logs['fresh-release-proof.log'])==d['release.complete']['freshProofSha256'] and sha(logs['prior-release.log'])==d['release.complete']['releaseLogSha256'] and re.search(rb'^ODISSEU_CONTABO_WHATSAPP_READY$',logs['prior-release.log'],re.M) and re.search(rb'^NODE_SUCCESSOR_FROZEN_RELEASE_GUARD_PASS_NO_RELEASE [1-9][0-9]*$',logs['start-frozen.log'],re.M),'incident-phase-logs')
    stage=root_dir/'cutover'/readmit['stage'];require(sha(exact(stage/'start-frozen.py',uid,0o400))==readmit['startSha256'] and sha(exact(stage/'prove-release.py',uid,0o400))==readmit['releaseProofSha256'],'incident-stage-code')
    t=d['telemetry-repin/complete.json'];require(t['schemaSha256']==cfg['telemetrySchemaSha256'] and sha(exact(a/'telemetry-repin'/'exporter.py',uid,0o400,1024*1024))==cfg['initialExporterSha256'] and sha(exact(telemetry_dir/'exporter.py',uid,0o600,1024*1024))==t['exporterSha256'],'incident-exporter')
    nc={**cfg,'initial':new,'initialStage':readmit['stage'],'initialStatus':'NODE_SUCCESSOR_READMITTED_NO_RELEASE','initialExporterSha256':t['exporterSha256']}
    h=type(old_h)(base,decode(old_profile),nc);anchor={**parent,'current':new};physical,live=stable(h,anchor);require(live['identity']==new and live['ready'] is True and live['writerOpen'] is True and live['sourceRetired'] is True,'incident-ready')
    body={'protocol':PROTOCOL,'kind':KIND,'classification':'same-boot-fenced','oldProfileSha256':parent['profileSha256'],'parentRootReceiptSha256':parent['rootReceiptSha256'],'parentActivationCompleteSha256':parent['activationCompleteSha256'],'oldPriorIdentity':old,'newPriorIdentity':new,**tp,**{k:sha(raw[n]) for k,n in RECEIPTS.items()},'storageReceiptSha256':None,'checkpoint':n['checkpoint'],'sourceRetired':True,'writerOpen':True,'whatsappReady':True,'releaseAuthority':False}
    return validate(body),h,canonical(nc),anchor,physical,live
