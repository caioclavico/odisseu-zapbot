"""Read-only/pure integration to existing reviewed Node-only artifact machinery.

The caller must establish independent trusted local current identity, stable
host enrollment, build receipt and image inspect, and pass existing pinned
GitHub workflow/tree credentials. No production entry, network default, shell
execution, claim rotation, or implicit fallback in this module.
"""
from contract import plan,require,sha,digest,canonical,match,HEX
def node_only_preflight(p,*,current,candidate,artifact,version,previous_slots,node_policy,
                        github_api,workflow_sha,builder_tree,host_enrollment,
                        schema_policy_raw,parent_image,candidate_image,storage_sha,built_receipt,offline_proof):
    from lifecycle_v2 import _identity,live_covers
    from node_successor_v2 import decode_artifact,materialize
    from github_node_provenance_v2 import verify_candidate_provenance
    from candidate_builder import same_runtime_config
    p=plan(p);_identity(current['identity'],True);_identity(candidate)
    before=current['identity']
    require(current['sourceRetired'] is True and current['writerOpen'] is True and current['ready'] is True and live_covers(current,current['checkpoint']),'bridge-current-authority')
    require(host_enrollment==p['hostEnrollmentSha256'] and before['revision']==p['priorSourceSha'] and before['images']['node']==p['priorImageDigest'],'bridge-prior-binding')
    require(candidate['revision']==p['candidateSourceSha'] and candidate['images']['node']==p['candidateImageDigest'] and candidate['version']==version and candidate['schemaSha256']==before['schemaSha256'],'bridge-candidate-binding')
    require(all(candidate['images'][k]==before['images'][k] for k in before['images'] if k!='node'),'bridge-node-only')
    require(before['version']!=version and tuple(map(int,version[1:].split('.')))>tuple(map(int,before['version'][1:].split('.'))),'bridge-version-order')
    require(type(artifact)is bytes and sha(artifact)==p['artifactSha256'] and schema_policy_raw==canonical({'mode':'node-only-unchanged-schema','schemaSha256':before['schemaSha256'],'rollbackCompatible':True}) and sha(schema_policy_raw)==p['schemaPolicySha256'] and match(storage_sha,HEX),'bridge-artifact-schema')
    require(parent_image['Id']==p['priorImageDigest'] and candidate_image['Id']==p['candidateImageDigest'] and same_runtime_config(parent_image,candidate_image),'bridge-image-continuity')
    # Existing exact inverse-checked artifact slots, existing independent
    # provenance: these remain strict and no runtime source is selected by Site.
    t={'sourceSha':p['candidateSourceSha'],'version':version,'artifactSha256':p['artifactSha256'],'artifactSize':len(artifact)}
    pack=decode_artifact(artifact,t,node_policy);out=materialize(pack,previous_slots,node_policy)
    prov=verify_candidate_provenance(t,artifact,current,node_policy,api=github_api,expected_workflow_sha=workflow_sha,expected_builder_tree=builder_tree)
    parent_hashes={k:sha(v) for k,v in previous_slots.items()};out_hashes={k:sha(v) for k,v in out.items()}
    expected={'sourceSha':p['candidateSourceSha'],'artifactSha256':p['artifactSha256'],'profileSha256':node_policy.profile_sha,
       'current':before,'provenanceSha256':prov,'releaseAuthority':False,'candidate':candidate,
       'parentFileHashes':parent_hashes,'candidateFileHashes':out_hashes,'fixtureSha256':node_policy.fixture_sha,
       'status':'NODE_COPY_ONLY_BUILT_NO_RELEASE'}
    require(built_receipt==expected,'bridge-built-receipt-binding')
    require(type(offline_proof)is dict and set(offline_proof)=={'kind','images','fixtureSha256','runtimeConfigPreserved','rollbackExecutionVerified','releaseAuthority'} and offline_proof['kind']=='node-successor-offline-v2' and offline_proof['fixtureSha256']==node_policy.fixture_sha and offline_proof['runtimeConfigPreserved'] is True and offline_proof['rollbackExecutionVerified'] is False and offline_proof['releaseAuthority'] is False and set(offline_proof['images'])=={'previous','candidate'},'bridge-offline-fixture')
    for name,identity,hashes in [('previous',before,parent_hashes),('candidate',candidate,out_hashes)]:
        r=offline_proof['images'][name]
        require(type(r)is dict and set(r)=={'image','version','hashes','offlineLogSha256'} and r['image']==identity['images']['node'] and r['version']==identity['version'] and r['hashes']==hashes and match(r['offlineLogSha256'],HEX),'bridge-offline-image-binding')
    return {'artifactVerified' :True,'sourceRetired':True,'storageIdentitySha256':storage_sha,
      'schemaPolicyVerified':True,'priorReady':True,'runtimeIdentitySha256':digest(before),
      'provenanceSha256':prov,'buildReceiptSha256':digest(built_receipt),'offlineProofSha256':digest(offline_proof),'artifactSha256':p['artifactSha256'],'schemaPolicySha256':p['schemaPolicySha256'],
      'hostEnrollmentSha256':host_enrollment,'candidateImageDigest':p['candidateImageDigest']}
