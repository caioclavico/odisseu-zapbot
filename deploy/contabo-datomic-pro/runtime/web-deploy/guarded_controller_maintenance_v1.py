"""Fixed reviewed host-code/template transition, not a candidate release.
No generic path selected from owner data. Offline plan is derived from exact
old code and reviewed bytes. Installation is deliberately only allowed after
an independently verified, drained and revoked same-holder state. A new
fresh-claim frozen start must be done by a separate typed phase; no caller
may restart the archived controller or derive authority from this receipt."""
import os,pathlib
from plan_contract import canonical,decode,fields,require,sha,HEX64,matches
from preparation_bridge import directory,read_exact
from candidate_builder import exclusive,sync
from prior_restore_activation_v2 import inventory
from admitted_host_v2 import HOST_CODE,valid_host_code,GUARDED_TOPOLOGY_SHA,GUARD_SHA,DEPLOYED_WITNESS_19S_SHA
from runtime_incident_transition_v1 import approval
OLD_TOPOLOGY_SHA='dd6905acae7f07a00e735129f45e2f05e4b8bf971c8856441ec19553b3380fbf'
TEMPLATES=('controller.py','prove-release.py','start-frozen.py')

def plan(old_code,old_templates,new_collector,new_guard,wiring):
    require(set(old_code)==set(HOST_CODE) and old_code['physical_topology.py']==OLD_TOPOLOGY_SHA and old_code['witness_emission.py']==DEPLOYED_WITNESS_19S_SHA and valid_host_code(old_code),'guarded-maintenance-old-host-code')
    require(sha(new_collector)==GUARDED_TOPOLOGY_SHA and sha(new_guard)==GUARD_SHA and set(old_templates)==set(TEMPLATES),'guarded-maintenance-reviewed-host-code')
    oldtp={k:sha(v) for k,v in old_templates.items()};newtp=wiring(*(old_templates[k] for k in TEMPLATES),oldtp,GUARDED_TOPOLOGY_SHA,GUARD_SHA)
    require(set(newtp)==set(TEMPLATES) and all(type(v) is bytes for v in newtp.values()),'guarded-maintenance-template-output')
    new_code={**old_code,'physical_topology.py':GUARDED_TOPOLOGY_SHA,'topology_cycle_guard.py':GUARD_SHA};require(valid_host_code(new_code),'guarded-maintenance-new-host-code')
    return {'oldCode':old_code,'newCode':new_code,'oldTemplates':oldtp,'newTemplates':{k:sha(v) for k,v in newtp.items()},'releaseAuthority':False},newtp

def validate_plan(p,review):
    require(p['oldHostCodeManifestSha256']==sha(canonical(review['oldCode'])) and p['newHostCodeManifestSha256']==sha(canonical(review['newCode'])) and p['oldTemplateSha256']==sha(canonical(review['oldTemplates'])) and p['guardedTemplateSha256']==sha(canonical(review['newTemplates'])),'guarded-maintenance-owner-code-pins')
    return True

def install_after_drain(directory_root,controller_root,template_root,review,old_templates,new_templates,new_collector,new_guard,*,owner_raw,verify_site,incident_evidence,incident_evidence_sha,journal,claimed_at,verify_frozen,drain_receipt,expected_identity,uid=0):
    """Concrete filesystem transaction only, tested against disposable files.
    The caller must supply the independently verified fixed root drain receipt
    and local frozen probe. Any interruption leaves immutable intent and
    archive. No rollback/retry or service starts are performed here."""
    ar,cr,tr=map(pathlib.Path,(directory_root,controller_root,template_root));directory(ar.parent,uid,0o700)
    p=approval(owner_raw,verify_site,claimed_at,incident_evidence,incident_evidence_sha);validate_plan(p,review)
    require(journal.locked,'guarded-maintenance-lock');claimed=journal._checked('runtime-incident-'+p['ticket']+'-intent.json')
    require(claimed['approvalSha256']==sha(owner_raw) and claimed['claimedAt']==claimed_at and claimed['priorIdentity']==expected_identity,'guarded-maintenance-claim')
    require(p['repairedPriorIdentity']==expected_identity and type(drain_receipt) is dict and drain_receipt.get('status')=='ROOT_DRAIN_FROZEN_NO_RELEASE' and drain_receipt.get('enrollmentSha256')==expected_identity['enrollmentSha256'] and all(matches(HEX64,drain_receipt.get(k)) for k in ('drainSha256','preparedSha256','controllerBindingSha256','controllerStopEvidenceSha256')),'guarded-maintenance-drain-proof')
    expected={'identity':expected_identity,'controllerInactive':True,'frameAbsent':True,'writerFrozen':True,'nodeQuiescent':True,'sourceRetired':True,'topologyVerified':True,'releaseAuthority':False}
    require(verify_frozen()==expected and not os.path.lexists(ar) and not os.path.lexists(cr/'topology_cycle_guard.py'),'guarded-maintenance-not-frozen-or-already-claimed')
    def code_read(k):
        f=cr/k;s=f.lstat();require(f.resolve()==f and s.st_uid==uid and s.st_nlink==1 and not s.st_mode&0o022,'guarded-maintenance-host-file');return read_exact(f,uid,s.st_mode&0o777,1024*1024)
    old_bytes={k:code_read(k) for k in review['oldCode']};require({k:sha(v) for k,v in old_bytes.items()}==review['oldCode'],'guarded-maintenance-old-bytes')
    require({k:sha(v) for k,v in old_templates.items()}==review['oldTemplates'] and {k:sha(v) for k,v in new_templates.items()}==review['newTemplates'] and all(read_exact(tr/k,uid,0o400,131072)==v for k,v in old_templates.items()) and sha(new_collector)==review['newCode']['physical_topology.py'] and sha(new_guard)==review['newCode']['topology_cycle_guard.py'],'guarded-maintenance-template-bytes')
    require(cr.stat().st_dev==tr.stat().st_dev==ar.parent.stat().st_dev,'guarded-maintenance-filesystem')
    at=claimed_at
    ar.mkdir(mode=0o700);sync(ar.parent)
    exclusive(ar/'intent.json',canonical({'ticket':p['ticket'],'approvalSha256':sha(owner_raw),'claimedAt':at,'drainReceiptSha256':sha(canonical(drain_receipt)),'review':review,'identity':expected_identity,'releaseAuthority':False}));exclusive(ar/'owner-approval.json',owner_raw);sync(ar)
    require(verify_frozen()==expected,'guarded-maintenance-pre-swap-drift')
    backup=ar/'old';backup.mkdir(mode=0o700);sync(ar)
    oldc=cr/'physical_topology.py';require(code_read('physical_topology.py')==old_bytes['physical_topology.py'],'guarded-maintenance-collector-drift')
    os.rename(oldc,backup/'physical_topology.py');sync(cr);sync(backup)
    exclusive(oldc,new_collector,0o444);exclusive(cr/'topology_cycle_guard.py',new_guard,0o444);sync(cr)
    for k in TEMPLATES:
        require(read_exact(tr/k,uid,0o400,131072)==old_templates[k],'guarded-maintenance-template-drift')
        os.rename(tr/k,backup/k);sync(tr);sync(backup);exclusive(tr/k,new_templates[k]);sync(tr)
    require({k:sha(code_read(k)) for k in review['newCode']}==review['newCode'] and all(sha(read_exact(tr/k,uid,0o400,131072))==review['newTemplates'][k] for k in TEMPLATES),'guarded-maintenance-new-bytes')
    # The verified frozen callback must not use a cached live authority or
    # rely on re-importing swapped modules. Caller supplies fresh read-only
    # observation in an isolated process pinned to the new host manifest.
    require(verify_frozen()==expected,'guarded-maintenance-post-swap-drift')
    done={'status':'GUARDED_HOST_CODE_INSTALLED_NO_RELEASE','ticket':p['ticket'],'identity':expected_identity,'archiveSha256':inventory(backup,uid),'newHostCodeManifestSha256':p['newHostCodeManifestSha256'],'guardedTemplateSha256':p['guardedTemplateSha256'],'releaseAuthority':False}
    exclusive(ar/'complete.json',canonical(done));sync(ar);return done
