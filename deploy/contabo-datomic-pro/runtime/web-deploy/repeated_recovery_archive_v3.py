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

def parent_chain(base,epoch,verify_site,verify_root,uid=0,*,full=True,installed_manifest=None,baseline_public=None,baseline_pin=None):
    """Return independently authenticated profile/root/activation/current/depth.
    Every historical profile and completion must match its successor's
    archived original. Reject forks/cycles; no scan or ambiguous selection.
    """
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
        require(mode in (old.ROOT_PROTOCOL,v.ROOT_PROTOCOL,v4.ROOT_PROTOCOL,boot.ROOT_PROTOCOL),'repeat-archive-domain')
        ticket=body['ticket'];require(matches(TICKET,ticket) and ticket not in ancestors,'repeat-archive-cycle')
        ancestors.add(ticket)
        stage=base/('prior-recovery-stage-'+ticket);archive=stage/'old-epoch'
        require(g['archiveName']==str(archive) and exact(stage/'root-receipt.json',uid,0o400)==r and exact(stage/'site-activation-ack.json',uid,0o400)==ack and exact(stage/'owner-approval.json',uid,0o400)==ap and exact(stage/'activation.complete',uid,0o400)==c,'repeat-archive-stage')
        nb=exact(epoch/'public-baseline.json',uid,0o400);nm=exact(stage/'new-manifest.json',uid,0o400)
        if mode in (v.ROOT_PROTOCOL,v4.ROOT_PROTOCOL,boot.ROOT_PROTOCOL):
            contract={v.ROOT_PROTOCOL:v,v4.ROOT_PROTOCOL:v4,boot.ROOT_PROTOCOL:boot}[mode]
            completion=contract.verify_completion(c,verify_root,ack,verify_site,r,ap,nb,nm)
            p=contract.approval(ap,verify_site,body['claimedAt'])
        else:
            completion=verify_signed(c,oldact.COMPLETE_PROTOCOL,verify_root)
            a=old.verify_activation_ack(ack,verify_site,r,verify_root,ap,completion['claimedAt'],nb,nm)
            p=old.approval(ap,verify_site,body['claimedAt'])
            require(fields(completion,{'protocol','kind','ticket','ackSha256','rootReceiptSha256','oldProfileSha256','newProfileSha256','newBaselineSha256','newCodeManifestSha256','oldEpochArchiveSha256','claimedAt','releaseAuthority'}) and completion['protocol']==oldact.COMPLETE_PROTOCOL and completion['kind']=='root-prior-recovery-activated-no-release' and completion['releaseAuthority'] is False and completion['ticket']==ticket and completion['ackSha256']==sha(ack) and completion['rootReceiptSha256']==sha(r) and all(completion[k]==a[k] for k in ('oldProfileSha256','newProfileSha256','newBaselineSha256','newCodeManifestSha256')),'repeat-archive-v2-complete')
        require(completion['newProfileSha256']==sha(raw) and completion['newCodeManifestSha256']==sha(nm) and sha(exact(archive/'profile.json',uid,0o400))==completion['oldProfileSha256'],'repeat-archive-profile')
        if mode==boot.ROOT_PROTOCOL:
            name='bootstrap-'+ticket
            require(profile.get('recoveryProtocol')=='v4-bootstrap' and profile['independentCodeManifestSha256']==p['independentCodeManifestSha256'] and {f.name for f in (archive/'journal').iterdir()}=={'lock',name+'-intent.json',name+'-terminal.json'} and all(not any((archive/n).iterdir()) for n in ('candidates','transactions','plans','terminal','baseline-rotations')),'repeat-archive-bootstrap-empty')
        else:
            require(profile['priorRestoreEvidenceSha256']==p['recoveryEvidenceSha256'] and sha(exact(archive/'journal'/'active.json',uid,0o600))==p['failedReleaseSha256'] and sha(exact(archive/'journal'/'candidate-pipeline-active.json',uid,0o600))==p['candidateProofSha256'] and not os.path.lexists(archive/'journal'/(p['failedReleaseTicket']+'-complete.json')),'repeat-archive-failure')
        if not links and installed_manifest is not None:require(sha(installed_manifest)==completion['newCodeManifestSha256'],'repeat-archive-installed-manifest')
        if full:require(inventory(archive,uid)==completion['oldEpochArchiveSha256'],'repeat-archive-inventory')
        link={'profileSha256':sha(raw),'rootReceiptSha256':sha(r),'activationCompleteSha256':sha(c),'current':body['current']}
        if links:
            child=links[-1][1]
            require(child['oldProfileSha256']==link['profileSha256'] and child['parentRootReceiptSha256']==link['rootReceiptSha256'] and child['parentActivationCompleteSha256']==link['activationCompleteSha256'],'repeat-archive-parent-pin')
        if links:
            child=links[-1][1]
            if child['protocol']==boot.ROOT_PROTOCOL:require(child['current']==link['current'],'repeat-archive-bootstrap-current')
            if child['protocol']==v4.ROOT_PROTOCOL:
                from normal_release_lineage_v4 import verify_chain
                from phase_journal import Journal
                previous_archive=links[-1][2]
                j=Journal(previous_archive/'journal',uid)
                require(baseline_public is not None and baseline_pin is not None,'repeat-archive-v4-baseline-key')
                with j.lock():lineage=verify_chain(previous_archive,j,link['profileSha256'],link,baseline_public,baseline_pin,failed=j._checked('active.json'))
                require(lineage['normalLineageSha256']==child['normalLineageSha256'] and lineage['normalPriorReleaseReceiptSha256']==child['normalPriorReleaseReceiptSha256'] and lineage['current']==child['normalPriorIdentity'] and sha(lineage['seedBaseline'])==child['oldBaselineSeedSha256'] and sha(lineage['effectiveBaseline'])==child['oldBaselineSha256'],'repeat-archive-v4-lineage')
        links.append((link,body,archive))
        if mode==old.ROOT_PROTOCOL:break
        require(os.path.lexists(archive/'prior-recovery.json'),'repeat-archive-parent-missing')
        epoch=archive
    return {**links[0][0],'depth':len(links)}
