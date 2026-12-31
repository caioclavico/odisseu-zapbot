"""Independently verify the immutable recovered lineage. Paths are derived
from verified ticket IDs, not provided by a Site request. Full archives
are hashed at review/activation, not every heartbeat."""
import os
from pathlib import Path
from plan_contract import canonical,decode,fields,sha,require,matches,HEX64,TICKET
from prior_restore_activation_v2 import exact,inventory,manifest
from prior_restore_reconciliation_v2 import signed as verify_signed
import prior_restore_reconciliation_v2 as old
import prior_restore_activation_v2 as oldact
import repeated_recovery_v3 as v
import normal_prior_restore_v4 as v4
import recovery_bootstrap_v4 as boot
import recovery_bootstrap_cold_v4 as coldboot
from cold_bootstrap_evidence_v4 import verify_envelope as verify_cold_evidence,topology_transition
import healthy_checkpoint_v5 as checkpoint
import runtime_incident_transition_v1 as incident_contract
import executor_code_transition_v1 as code_contract
import executor_code_runtime_reconcile_v1 as reconcile_code
import coherent_frozen_transition_v2 as coherent
from runtime_incident_evidence_v1 import PROTOCOL as INCIDENT_EVIDENCE, validate as validate_incident
from lifecycle_v2 import covers

def parent_chain(base,epoch,verify_site,verify_root,uid=0,*,full=True,installed_manifest=None,baseline_public=None,baseline_pin=None,include_history=False):
    """Return independently authenticated profile/root/activation/current/depth.
    Every historical profile and completion must match its successor's
    archived original. Reject forks/cycles; no scan or ambiguous selection.
    """
    import coherent_frozen_repair_transition_v1 as repair
    import emergency_frozen_transition_v1 as emergency
    from emergency_frozen_authority_v1 import evidence as emergency_evidence,approval as emergency_approval
    base=Path(base);epoch=Path(epoch)
    ancestors=set()
    links=[]
    while True:
        require(len(links)<v.MAX_LINKS and epoch.resolve()==epoch,'repeat-archive-depth')
        raw=exact(epoch/'profile.json',uid,0o400);profile=decode(raw)
        g=decode(exact(epoch/'prior-recovery.json',uid,0o400))
        require(fields(g,{'approvalEnvelope','rootReceiptEnvelope','ackEnvelope','completionEnvelope','archiveName','releaseAuthority'}) and g['releaseAuthority'] is False,'repeat-archive-record')
        ap,r,ack,c=[g[k].encode('ascii') for k in ('approvalEnvelope','rootReceiptEnvelope','ackEnvelope','completionEnvelope')]
        body=decode(decode(r)['payload'].encode('ascii'))
        mode=body.get('protocol')
        require(mode in (old.ROOT_PROTOCOL,v.ROOT_PROTOCOL,v4.ROOT_PROTOCOL,boot.ROOT_PROTOCOL,coldboot.ROOT_PROTOCOL,checkpoint.ROOT_PROTOCOL,incident_contract.ROOT,code_contract.ROOT,reconcile_code.ROOT,coherent.READY,repair.READY,emergency.READY),'repeat-archive-domain')
        ticket=body['ticket'];require(matches(TICKET,ticket) and ticket not in ancestors,'repeat-archive-cycle')
        ancestors.add(ticket)
        stage=base/('prior-recovery-stage-'+ticket);archive=stage/'old-epoch'
        require(g['archiveName']==str(archive) and exact(stage/'root-receipt.json',uid,0o400)==r and exact(stage/'site-activation-ack.json',uid,0o400)==ack and exact(stage/'owner-approval.json',uid,0o400)==ap and exact(stage/'activation.complete',uid,0o400)==c,'repeat-archive-stage')
        nb=exact(epoch/'public-baseline.json',uid,0o400);nm=exact(stage/'new-manifest.json',uid,0o400)
        if mode in (coherent.READY,repair.READY):
            evraw=exact(stage/'frozen-evidence.json',uid,0o400);review=decode(exact(stage/'review.json',uid,0o400))
            pr=exact(stage/'prepared-receipt.json',uid,0o400);start=exact(stage/'start-approval.json',uid,0o400)
            contract=repair if mode==repair.READY else coherent
            verified=contract.ready(r,verify_root,pr,ap,verify_site,evraw,review,start)
            completion=contract.completion(c,verify_root,ack,verify_site,r,verified)
            p,_=contract.approval(ap,verify_site,evraw,verify_root,body['claimedAt'],review)
            require(sha(nb)==body['newBaselineSha256'] and sha(nm)==body['newNormalCodeManifestSha256'],'repeat-archive-coherent-stage-pins')
            maint=decode(exact(stage/'maintenance-evidence.json',uid,0o400));require(sha(canonical(maint))==body['maintenanceEvidenceSha256'] and maint['releaseAuthority'] is False and maint['readmission']['current']==body['current'] and maint['readmission']['checkpoint']==body['checkpoint'],'repeat-archive-coherent-maintenance')
            physical=base/(('coherent-frozen-repair-' if mode==repair.READY else 'coherent-frozen-upgrade-')+ticket)
            require(set(maint['files'])=={'intent.json','complete.json','native-checkpoint.intent','native-checkpoint.json','old-stage-revocation.intent','recovery-statement.json','old-claim.json','new-claim.json','old-topology.json','rotate.intent','readmitted.json'} and all(matches(HEX64,v) for v in maint['files'].values()),'repeat-archive-coherent-maintenance-files')
            if full:require(all(sha(exact(physical/n,uid,0o400,1024*1024))==v for n,v in maint['files'].items()),'repeat-archive-coherent-maintenance-bytes')
            phases=[decode(exact(stage/(n+'.complete'),uid,0o400)) for n in ('frozen','prior-ready','telemetry')]
            require(sha(canonical(phases))==body['readyEvidenceSha256'] and all(q['current']==body['current'] and q['checkpoint']==body['checkpoint'] and q['releaseAuthority'] is False for q in phases),'repeat-archive-coherent-ready-phases')
        elif mode==emergency.READY:
            evraw=exact(stage/'frozen-evidence.json',uid,0o400);image_raw=exact(stage/'image-proof.json',uid,0o400)
            pr=exact(stage/'prepared-receipt.json',uid,0o400);start=exact(stage/'start-approval.json',uid,0o400)
            verified=emergency.ready(r,verify_root,pr,ap,verify_site,evraw,image_raw,start)
            completion=emergency.completion(c,verify_root,ack,verify_site,r,verified)
            p,ev=emergency_approval(ap,verify_site,evraw,verify_root,body['claimedAt'])
            require(sha(nb)==body['newBaselineSha256'] and sha(nm)==body['newNormalCodeManifestSha256'],'repeat-archive-emergency-stage-pins')
            maint=decode(exact(stage/'maintenance-evidence.json',uid,0o400));require(sha(canonical(maint))==body['maintenanceEvidenceSha256'] and maint['releaseAuthority'] is False and maint['current']==body['current'] and maint['checkpoint']==body['checkpoint'],'repeat-archive-emergency-maintenance')
            require(fields(maint,{'current','checkpoint','promotionSha256','physicalArchiveSha256','nativeCheckpointSha256','releaseAuthority'}) and all(matches(HEX64,maint[k]) for k in ('promotionSha256','physicalArchiveSha256','nativeCheckpointSha256')),'repeat-archive-emergency-maintenance-shape')
            if full:
                physical=base/('emergency-witness-'+ticket)
                require(inventory(physical/'promotion',uid)==maint['physicalArchiveSha256'] and sha(exact(physical/'promotion'/'completed-no-release.json',uid,0o400))==maint['promotionSha256'] and sha(exact(physical/'native-checkpoint.json',uid,0o400))==maint['nativeCheckpointSha256'],'repeat-archive-emergency-physical-inventory')
            phases=[decode(exact(stage/(n+'.complete'),uid,0o400)) for n in ('frozen','prior-ready','telemetry')]
            require(sha(canonical(phases))==body['readyEvidenceSha256'] and all(q['current']==body['current'] and q['checkpoint']==body['checkpoint'] and q['releaseAuthority'] is False for q in phases),'repeat-archive-emergency-phases')
        elif mode==incident_contract.ROOT:
            evraw=exact(stage/'incident-evidence.json',uid,0o400);ev=validate_incident(verify_signed(evraw,INCIDENT_EVIDENCE,verify_root))
            completion=incident_contract.completion(c,verify_root,ack,verify_site,r,ap,ev,sha(evraw));p=incident_contract.approval(ap,verify_site,body['claimedAt'],ev,sha(evraw))
            require(sha(nb)==body['newBaselineSha256'] and sha(nm)==body['newNormalCodeManifestSha256'],'repeat-archive-incident-stage-pins')
        elif mode in (code_contract.ROOT,reconcile_code.ROOT):
            contract=code_contract if mode==code_contract.ROOT else reconcile_code
            completion=contract.completion(c,verify_root,ack,verify_site,r,ap);p=contract.approval(ap,verify_site,body['claimedAt'])
            require(sha(nb)==body['newBaselineSha256'] and sha(nm)==body['newNormalCodeManifestSha256'],'repeat-archive-executor-code-stage')
        elif mode in (v.ROOT_PROTOCOL,v4.ROOT_PROTOCOL,boot.ROOT_PROTOCOL,coldboot.ROOT_PROTOCOL,checkpoint.ROOT_PROTOCOL):
            contract={v.ROOT_PROTOCOL:v,v4.ROOT_PROTOCOL:v4,boot.ROOT_PROTOCOL:boot,coldboot.ROOT_PROTOCOL:coldboot,checkpoint.ROOT_PROTOCOL:checkpoint}[mode]
            completion=contract.verify_completion(c,verify_root,ack,verify_site,r,ap,nb,nm)
            p=contract.approval(ap,verify_site,body['claimedAt'])
        else:
            completion=verify_signed(c,oldact.COMPLETE_PROTOCOL,verify_root)
            a=old.verify_activation_ack(ack,verify_site,r,verify_root,ap,completion['claimedAt'],nb,nm)
            p=old.approval(ap,verify_site,body['claimedAt'])
            require(fields(completion,{'protocol','kind','ticket','ackSha256','rootReceiptSha256','oldProfileSha256','newProfileSha256','newBaselineSha256','newCodeManifestSha256','oldEpochArchiveSha256','claimedAt','releaseAuthority'}) and completion['protocol']==oldact.COMPLETE_PROTOCOL and completion['kind']=='root-prior-recovery-activated-no-release' and completion['releaseAuthority'] is False and completion['ticket']==ticket and completion['ackSha256']==sha(ack) and completion['rootReceiptSha256']==sha(r) and all(completion[k]==a[k] for k in ('oldProfileSha256','newProfileSha256','newBaselineSha256','newCodeManifestSha256')),'repeat-archive-v2-complete')
        require(completion['newProfileSha256']==sha(raw) and completion['newNormalCodeManifestSha256' if mode in (incident_contract.ROOT,code_contract.ROOT,reconcile_code.ROOT,coherent.READY,repair.READY,emergency.READY) else 'normalCodeManifestSha256' if mode==checkpoint.ROOT_PROTOCOL else 'newCodeManifestSha256']==sha(nm) and sha(exact(archive/'profile.json',uid,0o400))==completion['oldProfileSha256'],'repeat-archive-profile')
        if mode in (coherent.READY,repair.READY):
            require(profile.get('recoveryProtocol')==('coherent-frozen-repair-v1' if mode==repair.READY else 'coherent-frozen-host-upgrade-v2') and profile['frozenEvidenceSha256']==p['frozenEvidenceSha256']==sha(evraw) and profile['independentCodeManifestSha256']==p['newIndependentCodeManifestSha256'],'repeat-archive-coherent-profile')
            require(sha(exact(archive/'journal'/'active.json',uid,0o600))==p['failedReleaseSha256'] and sha(exact(archive/'journal'/'candidate-pipeline-active.json',uid,0o600))==p['candidateProofSha256'] and not os.path.lexists(archive/'journal'/(p['failedReleaseTicket']+'-complete.json')),'repeat-archive-coherent-original-failure')
            name=('coherent-frozen-repair-' if mode==repair.READY else 'coherent-frozen-')+ticket;term=decode(exact(archive/'journal'/(name+'-ready.json'),uid,0o600));require(term['envelope'].encode('ascii')==r and term['envelopeSha256']==sha(r),'repeat-archive-coherent-terminal')
            before=decode(exact(archive/'host-profile.json',uid,0o400));afterraw=exact(epoch/'host-profile.json',uid,0o400);after=decode(afterraw)
            require(before['initial']==p['previousIdentity'],'repeat-archive-coherent-previous-identity')
            if mode==repair.READY:
                # Superseded prepared profile was never activated; authenticate
                # its separate receipt and claimed failed start, not a fake
                # parent genesis or successful original recovery.
                from coherent_frozen_repair_v1 import failed_start
                predecessor=base/('prior-recovery-stage-'+p['supersededTicket'])
                op=exact(predecessor/'owner-approval.json',uid,0o400);oe=exact(predecessor/'frozen-evidence.json',uid,0o400);ov=decode(exact(predecessor/'review.json',uid,0o400));opr=exact(predecessor/'prepared-receipt.json',uid,0o400)
                old_prepared=coherent.prepared(opr,verify_root,op,verify_site,oe,ov)
                require(old_prepared['current']==p['frozenIdentity'] and old_prepared['profileSha256']==p['profileSha256'] and old_prepared['failedReleaseSha256']==p['failedReleaseSha256'] and old_prepared['checkpoint']==decode(decode(evraw)['payload'].encode('ascii'))['checkpointFloor'],'repeat-archive-repair-predecessor')
                # Historical failed_start validates all original immutable
                # receipt/log bytes; the original old stage remains.
                from coherent_frozen_repair_v1 import EXTRA
                anchors=failed_start(predecessor,op,oe,ov,opr,old_prepared,verify_site,verify_root,base=base,uid=uid)
                require(all(anchors[k]==p[k] for k in EXTRA),'repeat-archive-repair-anchors')
                require(sha(exact(predecessor/'new-host-profile.json',uid,0o400))==old_prepared['newHostProfileSha256'],'repeat-archive-repair-old-host')
                before=decode(exact(predecessor/'new-host-profile.json',uid,0o400))
                require(before['initial']==p['frozenIdentity'],'repeat-archive-repair-old-identity')
            require(after['initial']==body['current'] and sha(canonical(before['hostCode']))==p['oldHostCodeManifestSha256'] and sha(canonical(after['hostCode']))==p['newHostCodeManifestSha256'] and sha(canonical(before['template']['hashes']))==p['oldTemplateSha256'] and sha(canonical(after['template']['hashes']))==p['newTemplateSha256'] and sha(afterraw)==body['newHostProfileSha256']==profile['hostProfileSha256'] and sha(exact(epoch/'admitted_host_v2.py',uid,0o400,1024*1024))==body['newEvidenceCodeSha256']==profile['evidenceSha256'] and after['initialExporterSha256']==body['newExporterSha256'],'repeat-archive-coherent-host')
            require(sha(exact(archive/'public-baseline.json',uid,0o400))==p['oldBaselineSha256'] and sha(exact(archive/'code'/'manifest.json',uid,0o444))==p['oldNormalCodeManifestSha256'],'repeat-archive-coherent-old-code')
            if full:require(inventory(stage/'old-independent',uid)==completion['oldIndependentArchiveSha256'],'repeat-archive-coherent-independent')
        elif mode==emergency.READY:
            require(profile.get('recoveryProtocol')=='emergency-witness-image-v1' and profile['frozenEvidenceSha256']==p['frozenEvidenceSha256']==sha(evraw) and profile['imageReceiptSha256']==body['imageReceiptSha256']==sha(image_raw) and profile['independentCodeManifestSha256']==p['newIndependentCodeManifestSha256'],'repeat-archive-emergency-profile')
            name='emergency-witness-'+ticket;require({f.name for f in (archive/'journal').iterdir()}=={'lock',name+'-intent.json',name+'-prepared.json',name+'-ready.json'} and all(not any((archive/n).iterdir()) for n in ('candidates','transactions','plans','terminal','baseline-rotations')),'repeat-archive-emergency-empty')
            term=decode(exact(archive/'journal'/(name+'-ready.json'),uid,0o600));require(term['envelope'].encode('ascii')==r and term['envelopeSha256']==sha(r),'repeat-archive-emergency-terminal')
            before_raw=exact(archive/'host-profile.json',uid,0o400);after_raw=exact(epoch/'host-profile.json',uid,0o400);before=decode(before_raw);after=decode(after_raw);previous=decode(exact(archive/'profile.json',uid,0o400))
            mutable={'initial','initialStage','initialStatus','initialExporterSha256'}
            require(set(before)==set(after) and all(before[k]==after[k] for k in before if k not in mutable) and before['initial']==ev['priorIdentity'] and after['initial']==body['current'] and after['initialStage']==body['stage'] and after['initialExporterSha256']==body['newExporterSha256'] and after['initialStatus']=='NODE_SUCCESSOR_READMITTED_NO_RELEASE' and sha(before_raw)==previous['hostProfileSha256'] and sha(after_raw)==profile['hostProfileSha256']==body['newHostProfileSha256'],'repeat-archive-emergency-host')
            require(previous['recoveryProtocol']=='coherent-frozen-repair-v1' and previous['builderTreeSha']==p['oldBuilderTreeSha'] and profile['builderTreeSha']==p['reviewedBuilderTreeSha'] and previous['evidenceSha256']==profile['evidenceSha256']==sha(exact(epoch/'admitted_host_v2.py',uid,0o400,1024*1024)) and exact(epoch/'admitted_host_v2.py',uid,0o400,1024*1024)==exact(archive/'admitted_host_v2.py',uid,0o400,1024*1024),'repeat-archive-emergency-executor')
            mutable={'recoveryProtocol','parentRootReceiptSha256','parentActivationCompleteSha256','frozenEvidenceSha256','imageReceiptSha256','independentCodeManifestSha256','hostProfileSha256','builderTreeSha'}
            require(set(previous)-mutable==set(profile)-mutable and all(previous[k]==profile[k] for k in previous if k not in mutable),'repeat-archive-emergency-profile-drift')
            from github_node_pack_v2 import verify_enrollment
            from emergency_witness_image_v1 import FIXED_SOURCE,BASE_SOURCE
            oldb=exact(archive/'public-baseline.json',uid,0o400);require(sha(oldb)==p['oldBaselineSha256'] and sha(exact(archive/'code'/'manifest.json',uid,0o444))==ev['rootManifestSha256'] and sha(exact(stage/'old-independent'/'code'/'manifest.json',uid,0o444))==ev['independentManifestSha256'],'repeat-archive-emergency-old-pins')
            ob,_=verify_enrollment(oldb,baseline_public,baseline_pin);newb,_=verify_enrollment(nb,baseline_public,baseline_pin);require(ob['previousSourceSha']==BASE_SOURCE and ob['previousVersion']=='v0.24.5' and ob['profileSha256']==p['profileSha256'] and newb=={**ob,'profileSha256':body['newProfileSha256'],'previousSourceSha':FIXED_SOURCE},'repeat-archive-emergency-baseline')
            if full:require(inventory(stage/'old-independent',uid)==completion['oldIndependentArchiveSha256'],'repeat-archive-emergency-independent')
        elif mode==incident_contract.ROOT:
            require(profile.get('recoveryProtocol')=='runtime-incident-v1' and profile['incidentEvidenceSha256']==p['incidentEvidenceSha256']==sha(evraw) and profile['independentCodeManifestSha256']==p['newIndependentCodeManifestSha256'] and not any(os.path.lexists(archive/'journal'/n) for n in ('active.json','candidate-pipeline-active.json')),'repeat-archive-incident-profile')
            name='runtime-incident-'+ticket;term=decode(exact(archive/'journal'/(name+'-terminal.json'),uid,0o600));require(term['envelope'].encode('ascii')==r and term['envelopeSha256']==sha(r),'repeat-archive-incident-terminal')
            before=decode(exact(archive/'host-profile.json',uid,0o400));after=decode(exact(epoch/'host-profile.json',uid,0o400));require(before['initial']==p['oldPriorIdentity'] and after['initial']==body['current'] and sha(canonical(before['hostCode']))==p['oldHostCodeManifestSha256'] and sha(canonical(after['hostCode']))==p['newHostCodeManifestSha256'],'repeat-archive-incident-host')
            require(sha(canonical(before['template']['hashes']))==p['oldTemplateSha256'] and sha(canonical(after['template']['hashes']))==p['guardedTemplateSha256'],'repeat-archive-incident-templates')
            if full:require(inventory(stage/'old-independent',uid)==completion['oldIndependentArchiveSha256'],'repeat-archive-incident-independent')
        elif mode in (code_contract.ROOT,reconcile_code.ROOT):
            reconciled=mode==reconcile_code.ROOT
            require(profile.get('recoveryProtocol')==('executor-code-runtime-reconcile-v1' if reconciled else 'executor-code-v1') and profile['independentCodeManifestSha256']==p['newIndependentCodeManifestSha256'] and profile['normalLineageSha256']==p['normalLineageSha256'] and profile['normalPriorReleaseReceiptSha256']==p['normalPriorReleaseReceiptSha256'],'repeat-archive-executor-code-profile')
            name='executor-code-'+ticket;require({f.name for f in (archive/'journal').iterdir()}=={'lock',name+'-intent.json',name+'-terminal.json'} and all(not any((archive/n).iterdir()) for n in ('candidates','transactions','plans','terminal','baseline-rotations')),'repeat-archive-executor-code-empty')
            term=decode(exact(archive/'journal'/(name+'-terminal.json'),uid,0o600));require(term['envelope'].encode('ascii')==r and term['envelopeSha256']==sha(r),'repeat-archive-executor-code-terminal')
            host=exact(archive/'host-profile.json',uid,0o400);before=decode(host);after_raw=exact(epoch/'host-profile.json',uid,0o400);after=decode(after_raw)
            if reconciled:
                oldrec=decode(exact(archive/'prior-recovery.json',uid,0o400));oldrr=oldrec['rootReceiptEnvelope'].encode('ascii')
                oldbody=verify_signed(oldrr,incident_contract.ROOT,verify_root)
                eraw=exact(stage/'runtime-fence-evidence.json',uid,0o400)
                require(sha(oldrr)==p['parentRootReceiptSha256'] and oldbody['current']==p['previousPriorIdentity'] and sha(oldrec['completionEnvelope'].encode('ascii'))==p['parentActivationCompleteSha256'],'repeat-archive-runtime-reconcile-parent')
                evidence=reconcile_code.verified_evidence(eraw,verify_root,{k:p[k] for k in reconcile_code.REQUEST},oldbody['checkpoint'])
                require(profile['runtimeFenceEvidenceSha256']==sha(eraw) and before['initial']==p['previousPriorIdentity'] and after['initial']==body['current']==p['priorIdentity'] and sha(after_raw)==p['newHostProfileSha256'] and set(before)==set(after) and all(before[k]==after[k] for k in before if k not in {'initial','initialStage','initialStatus','initialExporterSha256'}),'repeat-archive-code-runtime-host')
            else:require(host==after_raw and before['initial']==body['current']==p['priorIdentity'],'repeat-archive-executor-code-host')
            require(sha(exact(archive/'public-baseline.json',uid,0o400))==p['oldBaselineSha256'],'repeat-archive-executor-code-old-baseline')
            prevp=decode(exact(archive/'profile.json',uid,0o400));ev=exact(epoch/'admitted_host_v2.py',uid,0o400,1024*1024)
            require(ev==exact(archive/'admitted_host_v2.py',uid,0o400,1024*1024) and sha(host)==prevp['hostProfileSha256'] and sha(after_raw)==profile['hostProfileSha256'] and sha(ev)==prevp['evidenceSha256']==profile['evidenceSha256'] and prevp['builderTreeSha']==p['oldBuilderTreeSha'] and profile['builderTreeSha']==p['newBuilderTreeSha'] and profile['parentRootReceiptSha256']==p['parentRootReceiptSha256'] and profile['parentActivationCompleteSha256']==p['parentActivationCompleteSha256'],'repeat-archive-executor-code-same-host')
            mutable={'recoveryProtocol','parentRootReceiptSha256','parentActivationCompleteSha256','normalLineageSha256','normalPriorReleaseReceiptSha256','independentCodeManifestSha256','builderTreeSha','bootstrapEvidenceSha256','coldEvidenceSha256','incidentEvidenceSha256','ancestorEvidenceSha256','oldBaselineSeedSha256'}
            if reconciled:mutable|={'hostProfileSha256','runtimeFenceEvidenceSha256'}
            elif prevp.get('recoveryProtocol')=='coherent-frozen-repair-v1':
                # The exact preceding signed frozen proof remains in the
                # archived repair profile, never in the new code-only profile.
                require('frozenEvidenceSha256' not in profile and matches(HEX64,prevp.get('frozenEvidenceSha256')),'repeat-archive-code-after-coherent')
                mutable.add('frozenEvidenceSha256')
            require(set(prevp)-mutable==set(profile)-mutable and all(prevp[k]==profile[k] for k in prevp if k not in mutable) and sha(exact(archive/'code'/'manifest.json',uid,0o444))==p['oldNormalCodeManifestSha256'] and sha(exact(stage/'old-independent'/'code'/'manifest.json',uid,0o444))==p['oldIndependentCodeManifestSha256'] and (reconcile_code if reconciled else code_contract).evidence_digest(p,sha(after_raw),sha(ev))==p['newEvidenceSha256'],'repeat-archive-executor-code-evidence')
            from github_node_pack_v2 import verify_enrollment
            require(baseline_public is not None and baseline_pin is not None,'repeat-archive-executor-code-baseline-key')
            ob,_=verify_enrollment(exact(archive/'public-baseline.json',uid,0o400),baseline_public,baseline_pin);newb,_=verify_enrollment(nb,baseline_public,baseline_pin);require(ob['profileSha256']==p['oldProfileSha256'] and newb=={**ob,'profileSha256':p['newProfileSha256']},'repeat-archive-executor-code-baseline')
            if full:require(inventory(stage/'old-independent',uid)==completion['oldIndependentArchiveSha256'],'repeat-archive-executor-code-independent')
        elif mode==checkpoint.ROOT_PROTOCOL:
            require(profile.get('recoveryProtocol')=='v5-checkpoint' and profile['ancestorEvidenceSha256']==p['ancestorEvidenceSha256'] and profile['independentCodeManifestSha256']==p['independentCodeManifestSha256'] and not any(os.path.lexists(archive/'journal'/n) for n in ('active.json','candidate-pipeline-active.json')),'repeat-archive-checkpoint-profile')
            history=decode(exact(stage/'ancestor-history.json',uid,0o400));require(checkpoint.history_digest(history)==p['ancestorEvidenceSha256'] and len(history)==p['ancestorDepth'],'repeat-archive-checkpoint-history')
            older=decode(exact(archive/'prior-recovery.json',uid,0o400));orr=older['rootReceiptEnvelope'].encode('ascii');occ=older['completionEnvelope'].encode('ascii')
            pr=decode(decode(orr)['payload'].encode('ascii'));pc=decode(decode(occ)['payload'].encode('ascii'))
            verify_signed(orr,pr['protocol'],verify_root);verify_signed(occ,pc['protocol'],verify_root)
            require(history[-1]['rootReceiptSha256']==sha(orr)==p['parentRootReceiptSha256'] and history[-1]['activationCompleteSha256']==sha(occ)==p['parentActivationCompleteSha256'] and history[-1]['newProfileSha256']==p['oldProfileSha256']==pc['newProfileSha256'] and history[-1]['protocol']==pr['protocol'],'repeat-archive-checkpoint-anchor')
            anchor={'profileSha256':p['oldProfileSha256'],'rootReceiptSha256':sha(orr),'activationCompleteSha256':sha(occ),'current':pr['current'],'depth':len(history)}
            from normal_release_lineage_v4 import verify_chain
            from phase_journal import Journal
            j=Journal(archive/'journal',uid)
            require(baseline_public is not None and baseline_pin is not None,'repeat-archive-checkpoint-baseline-key')
            with j.lock():lineage=verify_chain(archive,j,anchor['profileSha256'],anchor,baseline_public,baseline_pin)
            require(checkpoint.predecessor(p,anchor,lineage,history)==body['current'],'repeat-archive-checkpoint-lineage')
        elif mode in (boot.ROOT_PROTOCOL,coldboot.ROOT_PROTOCOL):
            name='bootstrap-'+ticket
            require(profile.get('recoveryProtocol')==('v4-cold-bootstrap' if mode==coldboot.ROOT_PROTOCOL else 'v4-bootstrap') and profile['independentCodeManifestSha256']==p['independentCodeManifestSha256'] and {f.name for f in (archive/'journal').iterdir()}=={'lock',name+'-intent.json',name+'-terminal.json'} and all(not any((archive/n).iterdir()) for n in ('candidates','transactions','plans','terminal','baseline-rotations')),'repeat-archive-bootstrap-empty')
            if mode==coldboot.ROOT_PROTOCOL:
                cold=exact(stage/'cold-evidence.json',uid,0o400,131072)
                require(sha(cold)==p['coldEvidenceSha256']==profile['coldEvidenceSha256'],'repeat-archive-cold-evidence')
                prior={'profileSha256':p['oldProfileSha256'],'rootReceiptSha256':p['parentRootReceiptSha256'],'activationCompleteSha256':p['parentActivationCompleteSha256'],'current':p['previousPriorIdentity']}
                ev=verify_cold_evidence(cold,verify_root,prior,p['oldProfileSha256'],p['priorIdentity'])
                ot=decode(exact(stage/'old-cold-topology.json',uid,0o400,131072));nt=decode(exact(stage/'new-cold-topology.json',uid,0o400,131072))
                require(all(ev[k]==v for k,v in topology_transition(ot,nt,p['previousPriorIdentity'],p['priorIdentity']).items()),'repeat-archive-cold-topology')
                before=decode(exact(archive/'host-profile.json',uid,0o400,131072));after=decode(exact(epoch/'host-profile.json',uid,0o400,131072))
                allow={'initial','initialStage','initialStatus','initialExporterSha256'}
                require(set(before)==set(after) and all(before[k]==after[k] for k in before if k not in allow) and before['initial']==p['previousPriorIdentity'] and after['initial']==p['priorIdentity'] and before['initialExporterSha256']!=after['initialExporterSha256'] and before['initialStage']!=after['initialStage'] and after['initialStatus']=='NODE_SUCCESSOR_READMITTED_NO_RELEASE','repeat-archive-cold-host')
        else:
            require(profile['priorRestoreEvidenceSha256']==p['recoveryEvidenceSha256'] and sha(exact(archive/'journal'/'active.json',uid,0o600))==p['failedReleaseSha256'] and sha(exact(archive/'journal'/'candidate-pipeline-active.json',uid,0o600))==p['candidateProofSha256'] and not os.path.lexists(archive/'journal'/(p['failedReleaseTicket']+'-complete.json')),'repeat-archive-failure')
        if not links and installed_manifest is not None:require(sha(installed_manifest)==completion['newNormalCodeManifestSha256' if mode in (incident_contract.ROOT,code_contract.ROOT,reconcile_code.ROOT,coherent.READY,repair.READY,emergency.READY) else 'normalCodeManifestSha256' if mode==checkpoint.ROOT_PROTOCOL else 'newCodeManifestSha256'],'repeat-archive-installed-manifest')
        if full:require(inventory(archive,uid)==completion['oldNormalArchiveSha256' if mode in (incident_contract.ROOT,code_contract.ROOT,reconcile_code.ROOT,coherent.READY,repair.READY,emergency.READY) else 'oldEpochArchiveSha256'],'repeat-archive-inventory')
        link={'profileSha256':sha(raw),'rootReceiptSha256':sha(r),'activationCompleteSha256':sha(c),'current':body['current']}
        if links:
            child=links[-1][1]
            require(child['oldProfileSha256']==link['profileSha256'] and child['parentRootReceiptSha256']==link['rootReceiptSha256'] and child['parentActivationCompleteSha256']==link['activationCompleteSha256'],'repeat-archive-parent-pin')
        if links:
            child=links[-1][1]
            if child['protocol']==boot.ROOT_PROTOCOL:require(child['current']==link['current'],'repeat-archive-bootstrap-current')
            if child['protocol']==coldboot.ROOT_PROTOCOL:require(child['previousPriorIdentity']==link['current'] and child['current']==child['priorIdentity'],'repeat-archive-cold-bootstrap-current')
            if child['protocol']==code_contract.ROOT:
                require(child['current']==child['priorIdentity']==link['current'] and child['normalLineageSha256']==sha(b'[]') and child['normalPriorReleaseReceiptSha256']==link['rootReceiptSha256'],'repeat-archive-executor-code-lineage')
            if child['protocol']==reconcile_code.ROOT:
                require(child['previousPriorIdentity']==link['current'] and child['current']==child['priorIdentity'] and child['normalLineageSha256']==sha(b'[]') and child['normalPriorReleaseReceiptSha256']==link['rootReceiptSha256'],'repeat-archive-executor-code-runtime-lineage')
            if child['protocol'] in (coherent.READY,repair.READY):require(child['previousIdentity']==link['current'],'repeat-archive-coherent-parent-current')
            if child['protocol']==emergency.READY:
                ce=exact(base/('prior-recovery-stage-'+child['ticket'])/'frozen-evidence.json',uid,0o400)
                require(sha(ce)==child['frozenEvidenceSha256'] and emergency_evidence(ce,verify_root,child['claimedAt'])['priorIdentity']==link['current'],'repeat-archive-emergency-parent-current')
            if child['protocol']==incident_contract.ROOT:
                from normal_release_lineage_v4 import verify_chain
                from phase_journal import Journal
                old_archive=links[-1][2];j=Journal(old_archive/'journal',uid)
                require(baseline_public is not None and baseline_pin is not None,'repeat-archive-incident-baseline-key')
                with j.lock():lineage=verify_chain(old_archive,j,link['profileSha256'],link,baseline_public,baseline_pin)
                require(lineage['normalLineageSha256']==child['normalLineageSha256'] and lineage['normalPriorReleaseReceiptSha256']==child['normalPriorReleaseReceiptSha256'] and lineage['current']==child['oldPriorIdentity'] and sha(lineage['effectiveBaseline'])==child['oldBaselineSha256'],'repeat-archive-incident-lineage')
            if child['protocol']==v4.ROOT_PROTOCOL:
                from normal_release_lineage_v4 import verify_chain
                from phase_journal import Journal
                previous_archive=links[-1][2]
                j=Journal(previous_archive/'journal',uid)
                require(baseline_public is not None and baseline_pin is not None,'repeat-archive-v4-baseline-key')
                with j.lock():lineage=verify_chain(previous_archive,j,link['profileSha256'],link,baseline_public,baseline_pin,failed=j._checked('active.json'))
                require(lineage['normalLineageSha256']==child['normalLineageSha256'] and lineage['normalPriorReleaseReceiptSha256']==child['normalPriorReleaseReceiptSha256'] and lineage['current']==child['normalPriorIdentity'] and sha(lineage['seedBaseline'])==child['oldBaselineSeedSha256'] and sha(lineage['effectiveBaseline'])==child['oldBaselineSha256'],'repeat-archive-v4-lineage')
        links.append((link,body,archive))
        if mode in (old.ROOT_PROTOCOL,checkpoint.ROOT_PROTOCOL):break
        require(os.path.lexists(archive/'prior-recovery.json'),'repeat-archive-parent-missing')
        epoch=archive
    result={**links[0][0],'depth':len(links)}
    if include_history:
        result['history']=[{'protocol':b['protocol'],'oldProfileSha256':sha(exact(a/'profile.json',uid,0o400)),'newProfileSha256':l['profileSha256'],'rootReceiptSha256':l['rootReceiptSha256'],'activationCompleteSha256':l['activationCompleteSha256']} for l,b,a in reversed(links)]
        checkpoint.history_digest(result['history'])
    return result
