"""Concrete root proof records for Lifecycle V2.

Only an installed, reviewed local producer may create these files. The verifier
reads exact bytes in the enrolled proof directory and validates all relationships.
A Site ticket, candidate artifact or boolean from the network cannot create a
proof. Native restore evidence is separate from offline code-rollback evidence.
"""
from pathlib import Path
from plan_contract import require, decode, fields, sha, matches, HEX64
from lifecycle_v2 import checkpoint, covers
from sealed_executor import SealedLocal

KINDS=('candidate','restore','rollback','schema','announcement')

def _pins(record, keys):
    require(all(matches(HEX64,record[k]) for k in keys),'proof-digest')

def verify_records(p, records):
    require(set(records)=={k for k in KINDS if p['proofs'][k] is not None},'proof-record-set')
    for k in records:
        require(sha(records[k])==p['proofs'][k],'proof-record-pin')
    r={k:decode(v,32768) for k,v in records.items()}
    c=r['candidate']
    require(fields(c,{'kind','sourceSha','candidate','current','offlineTestSha256',
                      'artifactSha256','provenanceSha256','configProofSha256',
                      'offlineTestsPassed','provenanceVerified','noRuntimeMutation'}) and
            c['kind']=='candidate-v2' and c['sourceSha']==p['sourceSha'] and
            c['candidate']==p['candidate'] and c['current']==p['current'] and
            c['offlineTestsPassed'] is True and c['provenanceVerified'] is True and
            c['noRuntimeMutation'] is True,'candidate-proof')
    _pins(c,('offlineTestSha256','artifactSha256','provenanceSha256','configProofSha256'))
    b=r['restore']
    require(fields(b,{'kind','checkpoint','sourceKvsSha256','restoredKvsSha256',
                      'sealedBackupSha256','restoredCheckpoint','cipherAuthenticated',
                      'isolatedRestore','protectedObservationWindowSha256','sourceNativeReceiptSha256','sameAuthorityResumed'}) and b['kind']=='restore-v2' and
            b['checkpoint']==p['checkpoint'] and b['restoredCheckpoint']==p['checkpoint'] and
            b['sourceKvsSha256']==b['restoredKvsSha256'] and b['cipherAuthenticated'] is True and
            b['isolatedRestore'] is True and b['sameAuthorityResumed'] is True,'restore-proof')
    _pins(b,('sourceKvsSha256','sealedBackupSha256','protectedObservationWindowSha256','sourceNativeReceiptSha256'));checkpoint(b['restoredCheckpoint'])
    rb=r['rollback']
    require(fields(rb,{'kind','fromCandidate','targetImages','targetSchemaSha256',
                       'inverseConfigSha256','offlineTestSha256','offlineTestsPassed',
                       'currentSchemaCompatible','restoreDatabase','liveRollbackExecuted'}) and
            rb['kind']=='rollback-readiness-v2' and rb['fromCandidate']==p['candidate'] and
            rb['targetImages']==p['current']['images'] and
            rb['targetSchemaSha256']==p['candidate']['schemaSha256'] and
            rb['offlineTestsPassed'] is True and rb['currentSchemaCompatible'] is True and
            rb['restoreDatabase'] is False and rb['liveRollbackExecuted'] is False,'rollback-proof')
    _pins(rb,('inverseConfigSha256','offlineTestSha256'))
    if p['schemaChange']:
        m=r['schema']
        require(fields(m,{'kind','beforeSchemaSha256','afterSchemaSha256',
                          'migrationManifestSha256','dryRunProofSha256','beforeCheckpoint',
                          'afterCheckpoint','restoredCloneOnly','nonDestructive',
                          'previousImagesCompatible'}) and m['kind']=='schema-rehearsal-v2' and
                m['beforeSchemaSha256']==p['current']['schemaSha256'] and
                m['afterSchemaSha256']==p['candidate']['schemaSha256'] and
                m['beforeCheckpoint']==p['checkpoint'] and covers(m['afterCheckpoint'],m['beforeCheckpoint']) and
                m['restoredCloneOnly'] is True and m['nonDestructive'] is True and
                m['previousImagesCompatible'] is True,'schema-proof')
        _pins(m,('migrationManifestSha256','dryRunProofSha256'))
    if p['announcement']['mode']!='none':
        a=r['announcement']
        require(fields(a,{'kind','sourceSha','version','previewSha256','audience',
                          'runtimeProofSha256','localPrivateAudience','positiveActivity168h',
                          'membershipRechecked','optOutRechecked','durableIdempotency',
                          'readyRequired','noRealSends'}) and
                a['kind']=='announcement-rehearsal-v2' and
                (a['sourceSha'],a['version'],a['previewSha256'],a['audience'])==
                (p['sourceSha'],p['version'],p['announcement']['previewSha256'],p['announcement']['audience']) and
                all(a[k] is True for k in ('localPrivateAudience','positiveActivity168h','membershipRechecked',
                'optOutRechecked','durableIdempotency','readyRequired','noRealSends')),'announcement-proof')
        _pins(a,('runtimeProofSha256',))
    return True


class RootProofs:
    """Only root-owned, no-links, pinned fixed files under enrolled directory."""
    def __init__(self,root,owner_uid=0):
        self.local=SealedLocal(Path(root),owner_uid)

    def verify(self,p):
        records={}
        for key in KINDS:
            if p['proofs'][key] is not None:
                records[key]=self.local.read(self.local.root/'proofs'/(key+'-v2.json'),32768)
        require(verify_records(p,records),'root-proof-records')
        b=decode(records['restore']);snapshot=decode(self.local.read(self.local.root/'proofs'/'snapshot-v2.json',32768))
        from observation_window_v2 import verify_window_receipt
        source_raw=self.local.read(self.local.root/'proofs'/'native-source-evidence.json',32768);source=decode(source_raw)
        require(sha(source_raw)==b['sourceNativeReceiptSha256'] and source['checkpoint']==p['checkpoint'] and
            source['status'] in ('NATIVE_SOURCE_CHECKPOINT_VERIFIED_NO_RELEASE','NATIVE_CACHED_EXACT_BASIS_VERIFIED_NO_RELEASE') and
            source['releaseAuthority'] is False,'root-proof-native-source-receipt')
        require(snapshot['rowSha256']==b['sourceKvsSha256'] and
            verify_window_receipt(self.local.root/'proofs'/'observation-window',b['protectedObservationWindowSha256'],
                b['sourceNativeReceiptSha256'],self.local.owner_uid,checkpoint=p['checkpoint'],snapshot=snapshot),'root-proof-window-receipt')
        return True
