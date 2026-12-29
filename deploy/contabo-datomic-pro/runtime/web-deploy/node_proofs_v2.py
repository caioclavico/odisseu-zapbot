"""Reusable concrete Node proof operations using existing KVS safety primitives.

The real native restore observer is a separately pinned local adapter: KVS
parity alone must never be presented as native Datomic identity/basis parity.
All output stays root-local. No release or rollback occurs here.
"""
from pathlib import Path
import os
from plan_contract import canonical,decode,require,fields,sha,matches,HEX40,HEX64,IMAGE
from candidate_builder import exclusive,sync
from preparation_bridge import directory,read_exact
from proof_operations import (snapshot_dump,build_proof,seal_dump,resource_guard)
from node_successor_v2 import NodePolicy,verify_images,exact_holder,same_live
from lifecycle_v2 import checkpoint,covers,PROTOCOL,live_covers

def same_checkpoint(a,b):
    # Signed native observations may have different witness nonces. Their
    # native identities, exact bases and durable snapshot commitments must match.
    return checkpoint(a)==checkpoint(b)

def prove(directory_path,built,policy,fixture,observe,verify_native_restore,exact_pg,*,acquire_snapshot,owner_uid=0,
          verify_images_fn=verify_images,restore_fn=build_proof,
          seal_fn=seal_dump,budget=resource_guard,docker=None,on_stage=None):
    def emit(phase,state,digest=None):
        if on_stage is not None:
            try:on_stage(phase,state,digest)
            except Exception:pass
    root=Path(directory_path);directory(root,owner_uid,0o700)
    require(type(policy) is NodePolicy,'node-proof-policy')
    state=exact_holder(observe,policy);require(state['identity']==built['current'],'node-proof-baseline')
    require(built['candidate']['images']['writer']==built['current']['images']['writer'] and
            built['candidate']['schemaSha256']==built['current']['schemaSha256'],'node-proof-role')
    proof_dir=root/'proofs';require(not os.path.lexists(proof_dir),'node-proof-already-attempted')
    proof_dir.mkdir(mode=0o700);sync(root)
    budget(proof_dir)
    tested=verify_images_fn(proof_dir,built,policy,fixture,observe,docker=docker,
                             owner_uid=owner_uid,budget=budget)
    require(tested['runtimeConfigPreserved'] is True and tested['rollbackExecutionVerified'] is False and
            tested['releaseAuthority'] is False and
            tested['images']['previous']['image']==state['identity']['images']['node'] and
            tested['images']['candidate']['image']==built['candidate']['images']['node'],
            'node-proof-offline')
    img_digest=exclusive(proof_dir/'offline-image-v2.json',canonical(tested))
    emit('image','complete',img_digest);emit('backup','in-progress')
    # A short native observation bracket surrounds the exported snapshot.
    # If the native commitment changes, preserve ambiguity and refuse; no
    # inferred identity/basis from timestamps or KVS row counts.
    before=exact_holder(observe,policy);require(same_live(state,before),'node-proof-before-snapshot')
    pg,image=exact_pg(before);require(matches(HEX64,pg) and matches(IMAGE,image),'node-proof-pg')
    budget(proof_dir)
    captured=acquire_snapshot(proof_dir,before)
    require(fields(captured,{'checkpoint','nativeIds','receiptSha256','raw','snapshot','windowReceiptSha256'}) and
            matches(HEX64,captured['windowReceiptSha256']) and covers(captured['checkpoint'],before['checkpoint']),
            'node-proof-protected-window')
    from observation_window_v2 import verify_window_receipt
    require(verify_window_receipt(proof_dir/'observation-window',captured['windowReceiptSha256'],captured['receiptSha256'],owner_uid,checkpoint=captured['checkpoint'],snapshot=captured['snapshot']),
            'node-proof-window-receipt')
    source_raw=read_exact(proof_dir/'native-source-evidence.json',owner_uid,0o400,32768)
    source=decode(source_raw,32768)
    require(sha(source_raw)==captured['receiptSha256'] and source['checkpoint']==captured['checkpoint'] and
        source['status'] in ('NATIVE_SOURCE_CHECKPOINT_VERIFIED_NO_RELEASE','NATIVE_CACHED_EXACT_BASIS_VERIFIED_NO_RELEASE') and
        source['releaseAuthority'] is False,'node-proof-source-evidence')
    raw,snapshot=captured['raw'],captured['snapshot'];native_cp=captured['checkpoint']
    after=exact_holder(observe,policy)
    require(same_live(before,after) and live_covers(after,native_cp),'node-proof-snapshot-authority-drift')
    backup_digest=exclusive(proof_dir/'snapshot-v2.json',canonical(snapshot))
    emit('backup','complete',backup_digest);emit('restore','in-progress')
    budget(proof_dir)
    restored=restore_fn(proof_dir,'odisseu-proof-pg:base-'+image[7:23],image,snapshot,
                        b'EXACT_KVS_RESTORE_PARITY_PASS',secret=raw)
    require(restored['status']=='ISOLATED_KVS_RESTORE_PARITY_PASS' and
            restored['releaseAuthority'] is False and restored['image']==image,
            'node-proof-kvs-restore')
    restore_digest=exclusive(proof_dir/'restore-kvs-v2.json',canonical(restored))
    # No claim of native restore success until the independent observer
    # actually reads the restored clone, with independent local evidence.
    native=verify_native_restore(proof_dir,raw,snapshot,restored,native_cp)
    require(fields(native,{'checkpoint','nativeReceiptSha256','restoredKvsSha256','isolated','noRuntimeMutation'}) and
            native['isolated'] is True and native['noRuntimeMutation'] is True and
            matches(HEX64,native['nativeReceiptSha256']) and
            native['restoredKvsSha256']==snapshot['rowSha256'] and
            same_checkpoint(native['checkpoint'],native_cp),'node-native-restore-proof')
    native_digest=exclusive(proof_dir/'restore-native-v2.json',canonical(native))
    encrypted=seal_fn(proof_dir,raw,snapshot)
    require(encrypted['releaseAuthority'] is False and encrypted['status']=='KVS_BACKUP_ENCRYPTED_VERIFIED_LOCAL_ONLY' and
            encrypted['rowSha256']==snapshot['rowSha256'],'node-proof-encrypted')
    enc_digest=exclusive(proof_dir/'encrypted-v2.json',canonical(encrypted))
    emit('restore','complete',native_digest);emit('rollback-image','in-progress')
    require(same_live(before,exact_holder(observe,policy)),'node-proof-after-restore-drift')
    current=built['current'];candidate=built['candidate'];cp=native_cp
    records={
      'candidate':{'kind':'candidate-v2','sourceSha':candidate['revision'],'candidate':candidate,
        'current':current,'offlineTestSha256':img_digest,'artifactSha256':built['artifactSha256'],
        'provenanceSha256':built['provenanceSha256'],'configProofSha256':img_digest,
        'offlineTestsPassed':True,'provenanceVerified':True,'noRuntimeMutation':True},
      'restore':{'kind':'restore-v2','checkpoint':cp,'sourceKvsSha256':snapshot['rowSha256'],
        'restoredKvsSha256':native['restoredKvsSha256'],'sealedBackupSha256':encrypted['backupSha256'],
        'restoredCheckpoint':native['checkpoint'],'cipherAuthenticated':True,'isolatedRestore':True,
        'protectedObservationWindowSha256':captured['windowReceiptSha256'],'sourceNativeReceiptSha256':captured['receiptSha256'],'sameAuthorityResumed':True},
      'rollback':{'kind':'rollback-readiness-v2','fromCandidate':candidate,'targetImages':current['images'],
        'targetSchemaSha256':current['schemaSha256'],'inverseConfigSha256':img_digest,'offlineTestSha256':img_digest,
        'offlineTestsPassed':True,'currentSchemaCompatible':True,'restoreDatabase':False,'liveRollbackExecuted':False}}
    pins={k:exclusive(proof_dir/(k+'-v2.json'),canonical(v)) for k,v in records.items()}
    emit('rollback-image','complete',pins['rollback'])
    pins.update(schema=None,announcement=None)
    # Keep raw proof commitments separately so operators can validate the
    # archive before any future root phase. Only a small digest is returned.
    exclusive(proof_dir/'proof-pins-v2.json',canonical({'pins':pins,'kvsRestoreSha256':restore_digest,
        'nativeRestoreSha256':native_digest,'encryptedReceiptSha256':enc_digest,'releaseAuthority':False}))
    sync(proof_dir);sync(root)
    return {'checkpoint':cp,'proofsSha256':sha(canonical(pins))}

def plan_from_proofs(active,proof_dir,profile,now,owner_uid=0):
    require(active['stage']=='proved' and active['releaseAuthority'] is False and
            active['profileSha256']==profile.sha256 and type(now) is int,
            'node-plan-active-proof')
    root=Path(proof_dir);directory(root,owner_uid,0o700)
    proof=decode(read_exact(root/'proof-pins-v2.json',owner_uid,0o400,32768),32768)
    pins=proof['pins']
    require(proof['releaseAuthority'] is False and sha(canonical(pins))==active['proofsSha256'] and
            pins['schema'] is None and pins['announcement'] is None,'node-plan-proof-pin')
    p={'protocol':PROTOCOL,'operation':'publish','sourceSha':active['sourceSha'],'version':active['version'],
        'current':active['current'],'candidate':active['candidate'],'changedRoles':['node'],'schemaChange':False,
        'checkpoint':active['checkpoint'],'proofs':pins,'profileSha256':profile.sha256,
        'priorReleaseReceiptSha256':None,'createdAt':now,'expiresAt':now+900,
        'announcement':{'mode':'none','audience':None,'previewSha256':None}}
    from lifecycle_proofs_v2 import verify_records
    verify_records(p,{k:read_exact(root/(k+'-v2.json'),owner_uid,0o400,32768) for k,v in pins.items() if v is not None})
    return canonical(p)
