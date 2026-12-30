"""Typed independent recovery mailbox for healthy checkpoint.
No generic commands, no automatic checkpoint approval, no candidate authority.
The same normal phase receipt can be re-emitted after an interrupted relay.
"""
import os
from plan_contract import canonical,decode,require,matches,sha,TICKET,HEX64
from candidate_builder import exclusive
from independent_recovery_machine_v1 import envelope,MAX
from independent_recovery_root_v1 import emit
from release_transport import read as mailbox_read
from healthy_checkpoint_v5 import REQUEST,PROTOCOL,ROOT_PROTOCOL,ACK_PROTOCOL,COMPLETE_PROTOCOL,RESUME_PROTOCOL,approval,signed,verify_ack,verify_completion,verify_resume
from healthy_checkpoint_entry_v5 import review,adjudicate,activate,stagefolder,unclaimed
from repeated_recovery_entry_v3 import read
from prior_restore_activation_v2 import stage_files

def cycle(j,enrollment,key,verify_site,normal_site,normal_root,inbox,outbox,*,transport_uid,clock,normal_profile,resume_adapter,owner_uid=0,review_call=review,stage_call=adjudicate,activate_call=activate,read_stage=stagefolder,unclaimed_call=unclaimed):
    profile=enrollment.profile_sha;manifest=enrollment.manifest_sha;changed=normal_profile!=profile
    def send(route,d):emit(outbox,route,envelope(route,d,key,clock()),owner_uid)
    public={'profileSha256':profile,'codeManifestSha256':manifest,'releaseAuthority':False}
    send('heartbeat-root',{'kind':'recovery-root-heartbeat-v1',**public,'parentRootReceiptSha256':enrollment.parent_root_sha,**({'normalLineageSha256':enrollment.normal_lineage_sha,'normalPriorReleaseReceiptSha256':enrollment.normal_prior_sha} if enrollment.normal_lineage_sha else {})})
    rows=list(inbox.iterdir());require(len(rows)<=1,'checkpoint-mailbox-ambiguous');pending=rows[0] if rows else None
    with j.lock():
        name='checkpoint-review-'+profile+'.json'
        if pending is None:
            if changed:
                review_record=j._checked(name);hits=[j._checked(f.name) for f in j.path.glob('checkpoint-complete-*-terminal.json') if j._checked(f.name)['reviewRequestSha256']==review_record['reviewRequestSha256']]
                require(len(hits)==1,'checkpoint-completion-pending');send('checkpoint-complete',hits[0]);return 'CHECKPOINT_WAIT_RESUME_NO_RELEASE'
            if os.path.lexists(j.path/name):r=j._checked(name)
            else:
                r=review_call(manifest);p=decode(r['reviewRequest'].encode('ascii'));require(sha(canonical(p))==r['reviewRequestSha256'] and p['oldProfileSha256']==profile and p['independentCodeManifestSha256']==manifest and p['parentRootReceiptSha256']==enrollment.parent_root_sha and p['releaseAuthority'] is False,'checkpoint-review-exact')
                j._write(name,r,True)
            send('checkpoint-ready',{'kind':'recovery-root-checkpoint-ready-v1',**public,'parentRootReceiptSha256':enrollment.parent_root_sha,'reviewRequest':r['reviewRequest'],'reviewRequestSha256':r['reviewRequestSha256'],'newBaselineEnvelope':r['newBaselineEnvelope']});return 'CHECKPOINT_REVIEW_READY_NO_RELEASE'
        raw=mailbox_read(pending,(transport_uid,),(0o600,),MAX);p=decode(decode(raw)['payload'].encode('ascii'));t=p['ticket'];require(matches(TICKET,t),'checkpoint-mailbox-ticket')
        domain=p['protocol'];expected={PROTOCOL:'checkpoint-stage-',ACK_PROTOCOL:'checkpoint-complete-',RESUME_PROTOCOL:'checkpoint-resume-'}.get(domain);require(expected and pending.name==expected+t+'.json','checkpoint-mailbox-domain')
        terminal=expected+t+'-terminal.json';intent=expected+t+'-intent.json';old=p['oldProfileSha256'];new=p['newProfileSha256']
        require((old==profile and (not changed or new==normal_profile)) or (domain==RESUME_PROTOCOL and new==profile==normal_profile),'checkpoint-mailbox-profile')
        if os.path.lexists(j.path/terminal):
            r=j._checked(terminal);i=j._checked(intent);require(i['approvalSha256']==sha(raw),'checkpoint-approval-replay')
            send(expected.removesuffix('-'),r);return 'CHECKPOINT_DURABLE_REEMIT_NO_RELEASE'
        if clock()>=p['expiresAt'] and not os.path.lexists(j.path/intent):
            phase={PROTOCOL:'stage',ACK_PROTOCOL:'activate',RESUME_PROTOCOL:'resume'}[domain];r=j._checked(name);q=r['reviewRequestSha256'];owner_sha=sha(raw)
            no='checkpoint-unclaimed-'+phase+'-'+t+'-'+owner_sha+'.json'
            if os.path.lexists(j.path/no):d=j._checked(no)
            else:
                root_sha=None;complete_sha=None
                if domain==PROTOCOL:
                    pp=approval(raw,normal_site,p['approvedAt']);require(not changed and decode(r['reviewRequest'].encode('ascii'))=={k:pp[k] for k in REQUEST},'checkpoint-unclaimed-review')
                    evidence=unclaimed_call(q,raw,phase)
                elif domain==ACK_PROTOCOL:
                    require(not changed,'checkpoint-unclaimed-activation-profile');s=stage_files(read_stage(t),owner_uid);verify_ack(raw,normal_site,s['root-receipt.json'],normal_root,s['owner-approval.json'],p['approvedAt'],s['new-baseline.json'],s['new-manifest.json']);root_sha=sha(s['root-receipt.json']);evidence=unclaimed_call(q,raw,phase)
                else:
                    require(changed and new==normal_profile and old==profile,'checkpoint-unclaimed-resume-profile')
                    s=stage_files(read_stage(t),owner_uid);ack=read(read_stage(t)/'site-activation-ack.json');c=read(read_stage(t)/'activation.complete')
                    pp=verify_resume(raw,verify_site,c,normal_root,ack,normal_site,s['root-receipt.json'],s['owner-approval.json'],s['new-baseline.json'],s['new-manifest.json'],p['approvedAt'])
                    rr=signed(s['root-receipt.json'],ROOT_PROTOCOL,normal_root);cc=signed(c,COMPLETE_PROTOCOL,normal_root);root_sha=sha(s['root-receipt.json']);complete_sha=sha(c)
                    adapted={**pp,'v3Ticket':t,'codeManifestSha256':pp['independentCodeManifestSha256'],'newBuilderTreeSha':pp['builderTreeSha']}
                    require(resume_adapter.verify_current(adapted,rr,cc) is True,'checkpoint-unclaimed-resume-physical')
                    evidence=sha(canonical({'phase':phase,'ownerEnvelopeSha256':owner_sha,'reviewRequestSha256':q,'oldProfileSha256':old,'newProfileSha256':new,'rootReceiptSha256':root_sha,'activationCompleteSha256':complete_sha,'normalTimersPaused':True,'releaseAuthority':False}))
                observed=clock();require(observed>=p['expiresAt'] and matches(HEX64,evidence),'checkpoint-unclaimed-observed')
                d={'kind':'recovery-root-checkpoint-unclaimed-v1',**public,'ticket':t,'phase':phase,'ownerEnvelopeSha256':owner_sha,'reviewRequestSha256':q,'rootReceiptSha256':root_sha,'activationCompleteSha256':complete_sha,'observedAt':observed,'noClaimEvidenceSha256':evidence}
                j._write(no,d,True)
            send('checkpoint-unclaimed',d);return 'CHECKPOINT_EXPIRED_UNCLAIMED_NO_RELEASE'
        if domain==PROTOCOL:
            at=j._checked(intent)['claimedAt'] if os.path.lexists(j.path/intent) else clock();p=approval(raw,normal_site,at);require(not changed and p['independentCodeManifestSha256']==manifest,'checkpoint-stage-current')
            r=j._checked(name);q=r['reviewRequestSha256'];require(decode(r['reviewRequest'].encode('ascii'))=={k:p[k] for k in REQUEST},'checkpoint-stage-review')
            if os.path.lexists(j.path/intent):
                # Root stage may already be durable. Never rerun physical or
                # metadata action, only re-emit exact signed root result.
                i=j._checked(intent);require(i['approvalSha256']==sha(raw),'checkpoint-stage-replay');s=stage_files(read_stage(t),owner_uid);inner,nb=s['root-receipt.json'],s['new-baseline.json'];require(s['owner-approval.json']==raw,'checkpoint-stage-old-approval')
            else:
                j._write(intent,{'approvalSha256':sha(raw),'claimedAt':clock(),'releaseAuthority':False},True);inner,nb=stage_call(q,raw)
            b=signed(inner,ROOT_PROTOCOL,normal_root);require(b['approvalSha256']==sha(raw) and b['ticket']==t and b['oldProfileSha256']==profile and b['newProfileSha256']==new and sha(nb)==p['newBaselineSha256'] and b['releaseAuthority'] is False,'checkpoint-root-stage')
            d={'kind':'recovery-root-checkpoint-stage-v1',**public,'reviewRequestSha256':q,'ticket':t,'rootReceiptEnvelope':inner.decode('ascii'),'newBaselineEnvelope':nb.decode('ascii')}
        elif domain==ACK_PROTOCOL:
            r=j._checked(name);q=r['reviewRequestSha256'];s=stage_files(read_stage(t),owner_uid)
            if os.path.lexists(j.path/intent):
                i=j._checked(intent);require(i['approvalSha256']==sha(raw),'checkpoint-complete-replay');inner=read(read_stage(t)/'activation.complete')
            else:
                require(not changed,'checkpoint-activation-profile');verify_ack(raw,normal_site,s['root-receipt.json'],normal_root,s['owner-approval.json'],clock(),s['new-baseline.json'],s['new-manifest.json'])
                j._write(intent,{'approvalSha256':sha(raw),'claimedAt':clock(),'releaseAuthority':False},True);inner=activate_call(t,raw)
            verify_completion(inner,normal_root,raw,normal_site,s['root-receipt.json'],s['owner-approval.json'],s['new-baseline.json'],s['new-manifest.json'])
            d={'kind':'recovery-root-checkpoint-complete-v1',**public,'reviewRequestSha256':q,'ticket':t,'completionEnvelope':inner.decode('ascii')}
        else:
            s=stage_files(read_stage(t),owner_uid);ack=read(read_stage(t)/'site-activation-ack.json');c=read(read_stage(t)/'activation.complete')
            if os.path.lexists(j.path/intent):
                i=j._checked(intent);require(i['approvalSha256']==sha(raw),'checkpoint-resume-replay');now=i['claimedAt']
            else:now=clock()
            p=verify_resume(raw,verify_site,c,normal_root,ack,normal_site,s['root-receipt.json'],s['owner-approval.json'],s['new-baseline.json'],s['new-manifest.json'],now)
            rr=signed(s['root-receipt.json'],ROOT_PROTOCOL,normal_root);cc=signed(c,COMPLETE_PROTOCOL,normal_root)
            q={**p,'v3Ticket':t,'codeManifestSha256':p['independentCodeManifestSha256'],'newBuilderTreeSha':p['builderTreeSha']}
            require(q['codeManifestSha256']==manifest and q['newProfileSha256']==normal_profile,'checkpoint-resume-pins')
            if os.path.lexists(j.path/intent):
                # Only confirm exact already completed repin/timers; never
                # repeat a partially interrupted config change or start.
                require(resume_adapter.verify_new(q,rr,cc) is True,'checkpoint-resume-interrupted')
            else:
                require(changed and resume_adapter.verify_current(q,rr,cc) is True,'checkpoint-resume-authority')
                j._write(intent,{'approvalSha256':sha(raw),'claimedAt':now,'releaseAuthority':False},True)
                resume_adapter.repin_and_start(q,rr,cc);require(resume_adapter.verify_new(q,rr,cc) is True,'checkpoint-resume-new-authority')
            d={'kind':'recovery-root-checkpoint-resume-v1','profileSha256':new,'codeManifestSha256':manifest,'ticket':t,'approvalSha256':sha(raw),'rootReceiptSha256':p['rootReceiptSha256'],'activationCompleteSha256':sha(c),'oldProfileSha256':old,'claimedAt':now,'finishedAt':clock(),'releaseAuthority':False}
        j._write(terminal,d,True);send(expected.removesuffix('-'),d);return 'CHECKPOINT_PHASE_RECEIPT_NO_RELEASE'
