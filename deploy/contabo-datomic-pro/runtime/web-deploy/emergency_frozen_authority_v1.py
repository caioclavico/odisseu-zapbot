"""Narrow frozen independent supervisor replacement authority.

Distinct from ordinary candidate release/failure. No invocation at import;
no start, image build, claim rotation, or release in this module. The frozen
observation is rechecked under both existing executor locks before any future
physical transaction. A prior signed READY receipt is history, not present health.
"""
import os,pathlib
from plan_contract import canonical,decode,fields,require,sha,matches,HEX64,HEX40,TICKET
from lifecycle_v2 import _identity,checkpoint,covers
from prior_restore_reconciliation_v2 import signed
from emergency_witness_image_v1 import PROTOCOL,BASE_SOURCE,BASE_IMAGE,OLD,NEW,FIXED_SOURCE,FIELDS

EVIDENCE=PROTOCOL+'-evidence'
OWNER=PROTOCOL+'-owner'
PINS={'profileSha256','parentRootReceiptSha256','parentActivationCompleteSha256','priorIdentity','hostBootSha256','storageContinuitySha256','stage','sealSha256','priorReleaseSha256','priorReleaseAttemptSha256','priorNodeMarkerSha256','checkpointFloor','nodeId','writerId','rootManifestSha256','independentManifestSha256'}
E_FIELDS=PINS|{'protocol','kind','observedAt','releaseAuthority'}
EXECUTOR_PINS={'oldBaselineSha256','oldBuilderTreeSha','reviewedExecutorSourceSha','reviewedBuilderTreeSha','reviewedExecutorArtifactSha256','newNormalCodeManifestSha256','newIndependentCodeManifestSha256'}
O_FIELDS=FIELDS|EXECUTOR_PINS|{'ticket','approvedAt','expiresAt','action'}

def evidence(raw,verify,now):
    e=signed(raw,EVIDENCE,verify)
    require(fields(e,E_FIELDS) and e['protocol']==EVIDENCE and e['kind']=='root-exact-runtime-fence-no-release' and e['releaseAuthority'] is False,'emergency-fence-evidence-shape')
    require(all(matches(HEX64,e[k]) for k in e if k.endswith('Sha256') or k in ('nodeId','writerId')) and e['nodeId']!=e['writerId'] and e['stage'].startswith('release-') and matches(HEX64,e['stage'][8:]),'emergency-fence-pins')
    require(type(now) is int and type(e['observedAt']) is int and e['observedAt']<=now<=e['observedAt']+1800,'emergency-fence-freshness')
    _identity(e['priorIdentity'],True);checkpoint(e['checkpointFloor'])
    require(e['priorIdentity']['revision']==BASE_SOURCE and e['priorIdentity']['version']=='v0.24.5' and e['priorIdentity']['images']['node']==BASE_IMAGE,'emergency-fence-prior-exact')
    return e

def approval(raw,verify_site,evidence_raw,verify_root,now):
    e=evidence(evidence_raw,verify_root,now);p=signed(raw,OWNER,verify_site)
    require(fields(p,O_FIELDS) and p['protocol']==PROTOCOL and p['action']=='stage-supervisor-only-frozen' and p['releaseAuthority'] is False and matches(TICKET,p['ticket']),'emergency-frozen-owner')
    require(type(p['approvedAt']) is int and type(p['expiresAt']) is int and e['observedAt']<=p['approvedAt']<=now<p['expiresAt']<=p['approvedAt']+1800,'emergency-frozen-owner-window')
    require(p['priorSourceSha']==BASE_SOURCE and p['reviewedSourceSha']==FIXED_SOURCE and p['version']=='v0.24.5' and p['oldNodeImage']==BASE_IMAGE and p['oldSupervisorSha256']==OLD and p['newSupervisorSha256']==NEW and p['frozenEvidenceSha256']==sha(evidence_raw),'emergency-frozen-owner-source')
    i=e['priorIdentity'];require(all(p[k]==e[k] for k in ('profileSha256','parentRootReceiptSha256','parentActivationCompleteSha256')) and all(p[k]==i[k] for k in ('claimSha256','enrollmentSha256','topologySha256')) and all(matches(HEX64,p[k]) for k in O_FIELDS if k.endswith('Sha256')) and all(matches(HEX40,p[k]) for k in ('oldBuilderTreeSha','reviewedBuilderTreeSha','reviewedExecutorSourceSha')),'emergency-frozen-owner-binding')
    return p,e

def observe(h,parent,profile,normal_manifest,independent_manifest,checkpoint_floor,quiet,normal_journal,independent_journal,clock):
    """Concrete read-only host observation; no synthetic successful drain.

    Caller separately authenticates the existing signed parent/resume and
    manifests, obtains both locks, and supplies its independently verified
    checkpoint floor. This routine refuses stale/changed claim or markers.
    """
    from admitted_host_v2 import ROOT,CUT
    from coherent_frozen_runtime_v2 import storage_identity
    from root_node_controls_v2 import roles
    from cold_bootstrap_host_v4 import archived_node_marker
    from prior_restore_activation_v2 import exact
    from claim_promotion_v2 import pin_edn
    require(os.geteuid()==0 and normal_journal.locked and independent_journal.locked and quiet() is True,'emergency-frozen-locks')
    require(h.journal() is None and {x.name for x in independent_journal.path.iterdir()}=={'epoch-anchor.json','lock'},'emergency-frozen-no-operations')
    x=h.context();i=x['identity'];require(i==parent['current'] and profile==parent['profileSha256'] and i['revision']==BASE_SOURCE and i['version']=='v0.24.5' and i['images']['node']==BASE_IMAGE,'emergency-frozen-physical-identity')
    app=roles(x['top']);svc=h.service()
    require(svc.get('ActiveState')=='inactive' and svc.get('MainPID')=='0' and h.marker_frozen() and h.node_quiescent() and not os.path.lexists(ROOT/'witness-public'/'frame.edn') and not os.path.lexists(x['stage']/'REVOKED'),'emergency-frozen-physical-fence')
    require(h.verify_frozen(x)==app and h.verify_frozen(x)==app,'emergency-frozen-full-topology');h.source(x)
    release=exact(ROOT/'node-release'/'release.json',0,0o444);attempt=exact(CUT/'release-attempt.json',0,0o400);before=exact(CUT/'node-maintenance-before-release.json',0,0o400)
    require(decode(release)=={'claimSha256':i['claimSha256'],'topologySha256':i['topologySha256'],'releaseAuthority':True} and decode(attempt)=={'claimSha256':i['claimSha256'],'topologySha256':i['topologySha256'],'sourceFrozen':True} and archived_node_marker(before)['phase']=='quiescent' and exact(ROOT/'witness-public'/'pins.edn',0,0o444)==pin_edn(x['pins']),'emergency-frozen-old-release-evidence')
    checkpoint(checkpoint_floor);require(all(checkpoint_floor['basis'][k]>=x['retirement']['bases'][k+'-db-basis'] for k in ('pokemon','platform')),'emergency-frozen-floor')
    result={'protocol':EVIDENCE,'kind':'root-exact-runtime-fence-no-release','profileSha256':profile,'parentRootReceiptSha256':parent['rootReceiptSha256'],'parentActivationCompleteSha256':parent['activationCompleteSha256'],'priorIdentity':i,'hostBootSha256':sha(pathlib.Path('/proc/sys/kernel/random/boot_id').read_bytes()),'storageContinuitySha256':storage_identity(h,x['top']),'stage':x['stage'].name,'sealSha256':sha(exact(x['stage']/'seal.json',0,0o400)),'priorReleaseSha256':sha(release),'priorReleaseAttemptSha256':sha(attempt),'priorNodeMarkerSha256':sha(before),'checkpointFloor':checkpoint_floor,'nodeId':app['node'],'writerId':app['writer'],'rootManifestSha256':normal_manifest,'independentManifestSha256':independent_manifest,'observedAt':clock(),'releaseAuthority':False}
    require(quiet() is True and h.c.read_root_claim()==x['claim'] and storage_identity(h,x['top'])==result['storageContinuitySha256'],'emergency-frozen-post-observe')
    return result,x


OPERATION='emergency-supervisor-image'
PHASE='emergency_readmitted'
class FrozenPromotion:
    """Internal capability constructed from the distinct signed owner/evidence
    plus the independently verified exact image and fresh checkpoint. Not a
    normal release plan, not accepted by the normal Site candidate routes.
    """
    def __init__(self,owner_raw,site_verify,evidence_raw,root_verify,clock,image_raw,cp):
        p,e=approval(owner_raw,site_verify,evidence_raw,root_verify,clock())
        from emergency_frozen_transition_v1 import image
        image_receipt=image(image_raw,root_verify,owner_raw,p)
        checkpoint(cp);require(covers(cp,e['checkpointFloor']),'emergency-promotion-checkpoint')
        prior=e['priorIdentity'];candidate={k:prior[k] for k in ('version','schemaSha256')};candidate.update(revision=FIXED_SOURCE,images={**prior['images'],'node':image_receipt['newImage']})
        self.plan={'operation':OPERATION,'protocol':PROTOCOL,'sourceSha':FIXED_SOURCE,'version':'v0.24.5','current':prior,'candidate':candidate,'changedRoles':['node'],'schemaChange':False,'announcement':{'mode':'none'},'checkpoint':cp,'profileSha256':e['profileSha256'],'ticket':p['ticket'],'ownerApprovalSha256':sha(owner_raw),'frozenEvidenceSha256':sha(evidence_raw),'imageReceiptSha256':sha(image_raw),'releaseAuthority':False}
        self.evidence=e;self.owner=p;self.clock=clock
    def check(self,plan):
        require(plan==self.plan and self.owner['approvedAt']<=self.clock()<self.owner['expiresAt'],'emergency-promotion-exact-plan');return True
