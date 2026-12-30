"""Composition of fixed independent recovery phases. No remote path/opcode
dispatch. The normal root machine remains separate. All results are durable
before transport forwards; root does not consume opaque inbox files.
"""
import os
from plan_contract import canonical,decode,require,matches,sha,TICKET,HEX64
from independent_recovery_machine_v1 import envelope,MAX
from independent_recovery_root_v1 import cycle as diagnosis_cycle,emit
from independent_recovery_v1 import signed,ROOT_PROTOCOL
from independent_recovery_reconcile_v1 import review_ready,phase,resume
from release_transport import read

def latest_restore(j,profile):
    with j.lock():
        paths=list(j.path.glob('restore-*-terminal.json'));require(len(paths)<=128,'independent-web-history-bound')
        rows=[]
        for path in paths:
            if not matches(TICKET,path.name.removeprefix('restore-').removesuffix('-terminal.json')):continue
            rr=j._checked(path.name);raw=rr['envelope'].encode('ascii');require(sha(raw)==rr['envelopeSha256'],'independent-web-restore-pin')
            p=decode(decode(raw)['payload'].encode('ascii'))
            if p['profileSha256']==profile and p['state']=='prior-restored-no-release':rows.append((p['ticket'],sha(raw),p['claimedAt']))
        rows.sort(key=lambda x:x[2]);require(len(rows)<=1,'independent-web-ambiguous-restore')
        return rows[0] if rows else None

def cycle(recovery,normal,enrollment,verify_site,key,verify_root,observe,restore_adapter,inbox,outbox,*,transport_uid,clock,normal_profile,normal_manifest,normal_builder,normal_source,parent_activation,normal_site,normal_root,review_call,stage_call,activate_call,resume_adapter,owner_uid=0,receipt_recover=None):
    old_profile=enrollment.profile_sha;manifest=enrollment.manifest_sha
    public={'profileSha256':old_profile,'codeManifestSha256':manifest,'releaseAuthority':False}
    def send(route,d):
        emit(outbox,route,envelope(route,d,key,clock()),owner_uid)
    send('heartbeat-root',{'kind':'recovery-root-heartbeat-v1',**public,'parentRootReceiptSha256':enrollment.parent_root_sha,**({'normalLineageSha256':enrollment.normal_lineage_sha,'normalPriorReleaseReceiptSha256':enrollment.normal_prior_sha} if enrollment.normal_lineage_sha else {})})
    rows=list(inbox.iterdir());require(len(rows)<=1,'independent-web-inbox-ambiguous')
    pending=rows[0] if rows else None
    # Normal code never changes in routine recovery; profile may only differ
    # while an exact signed V3 normal activation bridge is incomplete.
    changed=normal_profile!=old_profile
    if pending is not None and pending.name.startswith('resume-'):
        ticket=pending.name.removeprefix('resume-').removesuffix('.json')
        require(matches(TICKET,ticket) and pending.name=='resume-'+ticket+'.json','independent-resume-mailbox')
        raw=read(pending,(transport_uid,),(0o600,),MAX);p=decode(decode(raw)['payload'].encode('ascii'))
        require(p['ticket']==ticket and p['newProfileSha256']==normal_profile and (p['oldProfileSha256']==old_profile if changed else p['newProfileSha256']==old_profile),'independent-resume-mailbox-pin')
        # Resend after a completed repin: use old-profile pin from immutable
        # signed ticket, verified by resume(), never re-execute.
        if not changed:
            with recovery.lock():
                require(any(os.path.lexists(recovery.path/('resume-'+ticket+'-'+kind+'.json')) for kind in ('terminal','intent')),'independent-resume-not-pending')
        data=resume(recovery,raw,verify_site,normal_root,old_profile=p['oldProfileSha256'],manifest_sha=manifest,clock=clock,verify_current=resume_adapter.verify_current,repin_and_start=resume_adapter.repin_and_start,verify_new=resume_adapter.verify_new)
        send('resume',data);return 'INDEPENDENT_RESUME_RECEIPT_NO_RELEASE'
    # Restore result remains in independent journal across normal profile switch.
    found=latest_restore(recovery,old_profile)
    if pending is not None and (pending.name.startswith('v3-stage-') or pending.name.startswith('v3-complete-')):
        require(found is not None,'independent-web-no-restored-prior')
        rt,rs,_=found;prefix='v3-stage-' if pending.name.startswith('v3-stage-') else 'v3-complete-'
        t=pending.name.removeprefix(prefix).removesuffix('.json');require(matches(TICKET,t) and pending.name==prefix+t+'.json','independent-web-v3-mailbox')
        raw=read(pending,(transport_uid,),(0o600,),MAX);p=decode(decode(raw)['payload'].encode('ascii'));require(p['ticket']==t,'independent-web-v3-ticket')
        with recovery.lock():review=recovery._checked('review-'+rt+'-complete.json')
        if changed:require(prefix=='v3-complete-' and any(os.path.lexists(recovery.path/('v3-complete-'+t+'-'+kind+'.json')) for kind in ('terminal','intent')),'independent-web-pending-activation')
        data=phase(recovery,raw,normal_site,normal_root,restore_ticket=rt,review_sha=review['reviewRequestSha256'],profile_sha=old_profile,manifest_sha=manifest,clock=clock,stage_call=stage_call,activate_call=activate_call,receipt_recover=receipt_recover)
        send('review-stage' if prefix=='v3-stage-' else 'review-complete',data)
        return 'INDEPENDENT_V3_PHASE_RECEIPT_NO_RELEASE'
    if changed:
        # No new diagnosis or restore in an old independent epoch after normal
        # activation. Re-emit exact durable normal completion while awaiting
        # signed resume. Missing result is fail-preserved for explicit review.
        require(found is not None and pending is None,'independent-web-transition-pending')
        rt,_,_=found
        with recovery.lock():
            review=recovery._checked('review-'+rt+'-complete.json')
            files=[p for p in recovery.path.glob('v3-complete-*-terminal.json') if matches(TICKET,p.name.removeprefix('v3-complete-').removesuffix('-terminal.json'))]
            hits=[recovery._checked(p.name) for p in files if recovery._checked(p.name)['reviewRequestSha256']==review['reviewRequestSha256']]
            require(len(hits)==1,'independent-web-completion-ambiguous')
        send('review-complete',hits[0]);return 'INDEPENDENT_WAIT_RESUME_NO_RELEASE'
    result=diagnosis_cycle(recovery,normal,enrollment,verify_site,key,verify_root,observe,inbox,outbox,transport_uid=transport_uid,clock=clock,owner_uid=owner_uid,restore_adapter=restore_adapter)
    found=latest_restore(recovery,old_profile)
    if found is not None:
        rt,rs,_=found
        d=review_ready(recovery,rt,rs,verify_root,profile_sha=old_profile,manifest_sha=manifest,normal_manifest_sha=normal_manifest,normal_builder=normal_builder,normal_source=normal_source,parent_activation=parent_activation,review=review_call)
        send('review-ready',d)
    return result
