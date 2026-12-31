"""Inert exact successor profile/baseline derivation after frozen claim CAS.
No installation here. Existing five normal artifact slots are unchanged.
"""
from plan_contract import canonical,decode,require,sha,matches,HEX64,HEX40
from lifecycle_v2 import _identity,checkpoint,covers
from emergency_witness_image_v1 import BASE_SOURCE,FIXED_SOURCE,BASE_IMAGE
from root_node_controls_v2 import repin_source
from github_node_pack_v2 import ENROLLMENT,verify_enrollment
from baseline_rotation_v2 import _signed

MODE='emergency-witness-image-v1'

def derive(old_profile_raw,old_host_raw,old_baseline_raw,old_exporter,old_top,new_top,readmission,plan,owner,evidence,image_result,normal_manifest,independent_manifest,evidence_code,workflow,sign_baseline,bp,bpin):
    old=decode(old_profile_raw);host=decode(old_host_raw);prior=evidence['priorIdentity'];_identity(prior,True)
    require(old.get('recoveryProtocol')=='coherent-frozen-repair-v1' and sha(old_profile_raw)==owner['profileSha256']==evidence['profileSha256'] and sha(old_host_raw)==old['hostProfileSha256'] and host['initial']==prior and sha(old_exporter)==host['initialExporterSha256'] and sha(evidence_code)==old['evidenceSha256'] and sha(workflow)==old['workflowSha256'],'emergency-profile-old-authority')
    require(sha(old_baseline_raw)==owner['oldBaselineSha256'] and old['builderTreeSha']==owner['oldBuilderTreeSha'] and sha(normal_manifest)==owner['newNormalCodeManifestSha256'] and sha(independent_manifest)==owner['newIndependentCodeManifestSha256'] and matches(HEX40,owner['reviewedBuilderTreeSha']),'emergency-profile-executor-pins')
    import copy
    expected=copy.deepcopy(old_top);expected['roles']['node']=new_top['roles']['node']
    require(expected==new_top and old_top['roles']['node']['id']==evidence['nodeId'] and new_top['roles']['node']['id']!=evidence['nodeId'] and new_top['roles']['node']['image_id']==image_result['newImage'] and sha(canonical(old_top))==prior['topologySha256'],'emergency-profile-node-only-topology')
    require(readmission['status']=='NODE_SUCCESSOR_READMITTED_NO_RELEASE' and readmission['newNode']==new_top['roles']['node']['id'] and readmission['newWriter']==new_top['roles']['writer']['id'] and readmission['newWriterTunnel']==new_top['roles']['writer-tunnel']['id'] and readmission['nodeImage']==image_result['newImage'] and readmission['writerImage']==prior['images']['writer'],'emergency-profile-readmission')
    require(plan['current']==prior and plan['candidate']=={'revision':FIXED_SOURCE,'version':'v0.24.5','images':{**prior['images'],'node':image_result['newImage']},'schemaSha256':prior['schemaSha256']} and covers(plan['checkpoint'],evidence['checkpointFloor']),'emergency-profile-plan')
    # Claim is supplied as an exact additional root-authenticated commitment
    # by the physical CAS caller; never derive it from image metadata.
    require(matches(HEX64,readmission['newClaimSha256']) and readmission['newClaimSha256']!=prior['claimSha256'] and readmission['enrollmentSha256']!=prior['enrollmentSha256'],'emergency-profile-new-claim')
    cur={**plan['candidate'],'claimSha256':readmission['newClaimSha256'],'enrollmentSha256':readmission['enrollmentSha256'],'topologySha256':sha(canonical(new_top))};_identity(cur,True)
    oldpins={**{k:prior[k] for k in ('claimSha256','enrollmentSha256','topologySha256')},'node':evidence['nodeId'],'nodeImage':prior['images']['node']}
    newpins={**{k:cur[k] for k in ('claimSha256','enrollmentSha256','topologySha256')},'node':readmission['newNode'],'nodeImage':cur['images']['node']}
    exporter=repin_source(old_exporter,oldpins,newpins)
    newhost={**host,'initial':cur,'initialStage':'release-'+sha(canonical(plan)),'initialStatus':'NODE_SUCCESSOR_READMITTED_NO_RELEASE','initialExporterSha256':sha(exporter)};nh=canonical(newhost)
    n={**old,'recoveryProtocol':MODE,'parentRootReceiptSha256':evidence['parentRootReceiptSha256'],'parentActivationCompleteSha256':evidence['parentActivationCompleteSha256'],'frozenEvidenceSha256':owner['frozenEvidenceSha256'],'imageReceiptSha256':plan['imageReceiptSha256'],'independentCodeManifestSha256':sha(independent_manifest),'hostProfileSha256':sha(nh),'builderTreeSha':owner['reviewedBuilderTreeSha']};nr=canonical(n)
    b,_=verify_enrollment(old_baseline_raw,bp,bpin);require(b['profileSha256']==sha(old_profile_raw) and b['previousSourceSha']==BASE_SOURCE and b['previousVersion']=='v0.24.5','emergency-profile-baseline-prior')
    next_baseline={**b,'profileSha256':sha(nr),'previousSourceSha':FIXED_SOURCE};nb=canonical(_signed(ENROLLMENT,next_baseline,sign_baseline,bp,bpin));require(verify_enrollment(nb,bp,bpin)[0]==next_baseline,'emergency-profile-new-baseline')
    return cur,{'new-profile.json':nr,'new-host-profile.json':nh,'new-baseline.json':nb,'exporter-next.py':exporter,'new-evidence.py':evidence_code,'new-manifest.json':normal_manifest,'new-independent-manifest.json':independent_manifest}
