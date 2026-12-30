"""Bridge independently authenticated recovery to existing V3 normal-root
review, stage and completion envelopes. No new code changes are admitted as
part of routine recovery. The caller is a fixed root adapter, never a ticket
selected callable or path.
"""
import os
from plan_contract import canonical,decode,fields,require,matches,sha,HEX64,HEX40,TICKET
from independent_recovery_v1 import ROOT_PROTOCOL,NORMAL_ROOT_PROTOCOL,signed
import normal_prior_restore_v4 as v4
from repeated_recovery_v3 import REQUEST,PROTOCOL as V3,ROOT_PROTOCOL as V3_ROOT,COMPLETE_PROTOCOL as V3_COMPLETE,ACK_PROTOCOL,ROOT_FIELDS,COMPLETE_FIELDS,ACK_FIELDS,approval as v3_approval,hashes
from phase_journal import Journal

def review_ready(recovery,restore_ticket,restore_receipt_sha,verify_independent_root,*,profile_sha,manifest_sha,normal_manifest_sha,normal_builder,normal_source,parent_activation,review):
    require(type(recovery) is Journal and matches(TICKET,restore_ticket) and all(matches(HEX64,x) for x in (restore_receipt_sha,profile_sha,manifest_sha,normal_manifest_sha,parent_activation)) and matches(HEX40,normal_builder) and matches(HEX40,normal_source),'recovery-review-pin')
    name='review-'+restore_ticket
    with recovery.lock() as j:
        if os.path.lexists(j.path/(name+'-complete.json')):
            data=j._checked(name+'-complete.json')
            require(data['restoreReceiptSha256']==restore_receipt_sha and data['profileSha256']==profile_sha and data['codeManifestSha256']==manifest_sha,'recovery-review-resend')
            return data
        require(not os.path.lexists(j.path/(name+'-intent.json')),'recovery-review-orphan')
        rr=j._checked('restore-'+restore_ticket+'-terminal.json')
        raw=rr['envelope'].encode('ascii')
        require(rr['envelopeSha256']==sha(raw)==restore_receipt_sha,'recovery-review-restore-digest')
        domain=decode(decode(raw)['payload'].encode('ascii'))['protocol'];require(domain in (ROOT_PROTOCOL,NORMAL_ROOT_PROTOCOL),'recovery-review-restore-domain');restored=signed(raw,domain,verify_independent_root)
        normal=domain==NORMAL_ROOT_PROTOCOL;request_fields=v4.REQUEST if normal else REQUEST
        require(restored['kind']=='root-independent-recovery-restore-v1' and restored['state']=='prior-restored-no-release' and restored['ticket']==restore_ticket and restored['profileSha256']==profile_sha and restored['codeManifestSha256']==manifest_sha and restored['releaseAuthority'] is False and matches(HEX64,restored['recoveryEvidenceSha256']),'recovery-review-restore')
        j._write(name+'-intent.json',{'restoreReceiptSha256':restore_receipt_sha,'normalReviewedSourceSha':normal_source,'normalCodeManifestSha256':normal_manifest_sha,'releaseAuthority':False},exclusive=True)
        result=review(normal_source)
        require(fields(result,{'reviewRequest','reviewRequestSha256','newBaselineEnvelope','releaseAuthority'}) and result['releaseAuthority'] is False,'recovery-review-result')
        request_raw=result['reviewRequest'].encode('ascii');p=decode(request_raw,65536)
        require(fields(p,request_fields) and p['releaseAuthority'] is False and sha(request_raw)==result['reviewRequestSha256'] and sha(result['newBaselineEnvelope'].encode('ascii'))==p['newBaselineSha256'],'recovery-review-request')
        require(all(p[k]==restored[k] for k in ('profileSha256','parentRootReceiptSha256','failedReleaseTicket','failedReleaseSha256','planSha256','candidateProofSha256','recoveryEvidenceSha256')) and p['parentActivationCompleteSha256']==parent_activation and p['reviewedSourceSha']==normal_source and p['oldBuilderTreeSha']==p['newBuilderTreeSha']==normal_builder and p['newCodeManifestSha256']==normal_manifest_sha,'recovery-review-no-code-change')
        if normal:
            prior=j._checked('restore-'+restore_ticket+'-intent.json')['approval']['priorIdentity']
            require(p['normalPriorIdentity']==prior and all(p[k]==restored[k] for k in v4.NORMAL_FIELDS),'recovery-review-normal-prior')
        data={'kind':'recovery-root-review-v1','profileSha256':profile_sha,'codeManifestSha256':manifest_sha,'ticket':restore_ticket,'restoreReceiptSha256':restore_receipt_sha,**result}
        j._write(name+'-complete.json',data,exclusive=True)
        return data

def phase(recovery,owner_envelope,verify_normal_site,verify_normal_root,*,restore_ticket,review_sha,profile_sha,manifest_sha,clock,stage_call,activate_call,receipt_recover=None):
    """Bridge exact V3 owner phase to fixed root entry. Original nested
    normal root signature retained. Do not retry after an orphan intent.
    """
    require(type(recovery) is Journal and matches(TICKET,restore_ticket) and all(matches(HEX64,x) for x in (review_sha,profile_sha,manifest_sha)),'recovery-bridge-pins')
    outer=decode(owner_envelope,65536);unchecked=decode(outer['payload'].encode('ascii'))
    domain=unchecked['protocol'];require(domain in (V3,ACK_PROTOCOL,v4.PROTOCOL,v4.ACK_PROTOCOL),'recovery-bridge-domain')
    p=signed(owner_envelope,domain,verify_normal_site);ticket=p['ticket'];require(matches(TICKET,ticket) and p['releaseAuthority'] is False,'recovery-bridge-ticket')
    normal=domain in (v4.PROTOCOL,v4.ACK_PROTOCOL);stage=domain in (V3,v4.PROTOCOL);verb='stage' if stage else 'complete'
    request_fields=v4.REQUEST if normal else REQUEST;root_domain=v4.ROOT_PROTOCOL if normal else V3_ROOT;complete_domain=v4.COMPLETE_PROTOCOL if normal else V3_COMPLETE;root_fields=v4.ROOT_FIELDS if normal else ROOT_FIELDS;complete_fields=v4.COMPLETE_FIELDS if normal else COMPLETE_FIELDS;ack_fields=v4.ACK_FIELDS if normal else ACK_FIELDS
    name='v3-'+verb+'-'+ticket;owner_sha=sha(owner_envelope)
    with recovery.lock() as j:
        review=j._checked('review-'+restore_ticket+'-complete.json')
        req=decode(review['reviewRequest'].encode('ascii'))
        require(review['reviewRequestSha256']==review_sha and sha(canonical(req))==review_sha and review['profileSha256']==profile_sha and review['codeManifestSha256']==manifest_sha,'recovery-bridge-review')
        if os.path.lexists(j.path/(name+'-terminal.json')):
            data=j._checked(name+'-terminal.json');i=j._checked(name+'-intent.json')
            require(i['ownerEnvelopeSha256']==owner_sha and data['reviewRequestSha256']==review_sha,'recovery-bridge-resend')
            return data
        prior_intent=j._checked(name+'-intent.json') if os.path.lexists(j.path/(name+'-intent.json')) else None
        if prior_intent is not None:require(receipt_recover is not None and prior_intent['ownerEnvelopeSha256']==owner_sha and prior_intent['reviewRequestSha256']==review_sha and prior_intent['restoreTicket']==restore_ticket and prior_intent['ticket']==ticket,'recovery-bridge-orphan')
        now=prior_intent['claimedAt'] if prior_intent is not None else clock()
        if stage:
            require((v4.approval if normal else v3_approval)(owner_envelope,verify_normal_site,now)==p,'recovery-bridge-approval-shape')
            require(p['action']=='reconcile-prior-restored' and all(p[k]==req[k] for k in request_fields),'recovery-bridge-owner-review')
        else:
            previous=j._checked('v3-stage-'+ticket+'-terminal.json')
            root=previous['rootReceiptEnvelope'].encode('ascii')
            root_body=signed(root,root_domain,verify_normal_root)
            require(fields(p,ack_fields) and hashes(p) and root_body['claimedAt']<=p['approvedAt'] and previous['reviewRequestSha256']==review_sha and p['action']=='activate-recovered-profile' and p['rootReceiptSha256']==sha(root) and p['oldProfileSha256']==profile_sha==req['profileSha256'] and all(p[k]==req[k] for k in ('newProfileSha256','newEvidenceSha256','newBaselineSha256','newCodeManifestSha256','parentRootReceiptSha256')),'recovery-bridge-owner-ack')
        require(type(now) is int and type(p['approvedAt']) is int and type(p['expiresAt']) is int and p['approvedAt']<=now<p['expiresAt']<=p['approvedAt']+1800,'recovery-bridge-expired')
        if prior_intent is None:
            j._write(name+'-intent.json',{'ownerEnvelopeSha256':owner_sha,'reviewRequestSha256':review_sha,'restoreTicket':restore_ticket,'ticket':ticket,'claimedAt':now,'releaseAuthority':False},exclusive=True)
            result=(stage_call if stage else activate_call)(review_sha,ticket,owner_envelope)
        else:result=receipt_recover(review_sha,ticket,owner_envelope,'stage' if stage else 'complete')
        # Fixed normal root helper returns original signed nested envelope and
        # exact public baseline; outer independent machine wrapper added later.
        data={'kind':'recovery-root-v3-'+verb+'-v1','profileSha256':profile_sha,'codeManifestSha256':manifest_sha,'reviewRequestSha256':review_sha,'ticket':ticket,'releaseAuthority':False}
        if stage:
            require(fields(result,{'rootReceiptEnvelope','newBaselineEnvelope'}),'recovery-bridge-stage-result')
            root=signed(result['rootReceiptEnvelope'].encode('ascii'),root_domain,verify_normal_root)
            restore=j._checked('restore-'+restore_ticket+'-terminal.json');require(sha(restore['envelope'].encode('ascii'))==review['restoreReceiptSha256'],'recovery-bridge-restore-pin');restored=decode(decode(restore['envelope'].encode('ascii'))['payload'].encode('ascii'))
            require(fields(root,root_fields) and hashes(root) and root['kind']==('root-failed-release-prior-restored-no-release-v4' if normal else 'root-failed-release-prior-restored-no-release-v3') and root['current']==restored['current'] and root['oldProfileSha256']==req['profileSha256'] and p['approvedAt']<=root['claimedAt']<p['expiresAt'] and all(root[k]==req[k] for k in root_fields&request_fields) and root['ticket']==ticket and root['approvalSha256']==owner_sha and root['releaseAuthority'] is False and root['newBaselineSha256']==sha(result['newBaselineEnvelope'].encode('ascii'))==req['newBaselineSha256'] and result['newBaselineEnvelope']==review['newBaselineEnvelope'] and all(root[k]==req[k] for k in ('newProfileSha256','newCodeManifestSha256','parentRootReceiptSha256','recoveryEvidenceSha256')),'recovery-bridge-root-stage')
        else:
            require(fields(result,{'completionEnvelope'}),'recovery-bridge-complete-result')
            comp=signed(result['completionEnvelope'].encode('ascii'),complete_domain,verify_normal_root)
            require(fields(comp,complete_fields) and hashes(comp) and comp['kind']==('root-prior-recovery-activated-no-release-v4' if normal else 'root-prior-recovery-activated-no-release-v3') and comp['oldProfileSha256']==profile_sha and p['approvedAt']<=comp['claimedAt']<p['expiresAt'] and comp['parentActivationCompleteSha256']==req['parentActivationCompleteSha256'] and comp['ticket']==ticket and comp['rootReceiptSha256']==p['rootReceiptSha256'] and comp['ackSha256']==owner_sha and comp['releaseAuthority'] is False and all(comp[k]==req[k] for k in ('newProfileSha256','newCodeManifestSha256','parentRootReceiptSha256','newBaselineSha256')) and (not normal or all(comp[k]==req[k] for k in v4.NORMAL_FIELDS)),'recovery-bridge-root-complete')
        data.update(result);j._write(name+'-terminal.json',data,exclusive=True)
        return data

RESUME_PROTOCOL='odisseu-contabo-independent-recovery-v1-resume'
RESUME_FIELDS={'protocol','action','ticket','v3Ticket','restoreTicket','reviewRequestSha256','rootReceiptSha256','activationCompleteSha256','ackSha256','oldProfileSha256','newProfileSha256','codeManifestSha256','normalCodeManifestSha256','newBaselineSha256','newBuilderTreeSha','approvedAt','expiresAt','releaseAuthority'}

def verify_resume_ticket(raw,verify_independent_site,old_profile,manifest_sha):
    p=signed(raw,RESUME_PROTOCOL,verify_independent_site)
    require(fields(p,RESUME_FIELDS) and p['protocol']==RESUME_PROTOCOL and p['action']=='resume-executor' and p['releaseAuthority'] is False and all(matches(TICKET,p[k]) for k in ('ticket','v3Ticket','restoreTicket')) and len({p['ticket'],p['v3Ticket'],p['restoreTicket']})==3 and all(matches(HEX64,p[k]) for k in p if k.endswith('Sha256')) and matches(HEX40,p['newBuilderTreeSha']) and p['oldProfileSha256']==old_profile and p['newProfileSha256']!=old_profile and p['codeManifestSha256']==manifest_sha and type(p['approvedAt']) is int and type(p['expiresAt']) is int and 0<p['expiresAt']-p['approvedAt']<=300,'recovery-resume-ticket')
    return p

def resume(recovery,raw,verify_independent_site,verify_normal_root,*,old_profile,manifest_sha,clock,verify_current,repin_and_start,verify_new):
    """Explicit signed Site owner ticket after authenticated V3 completion
    and independently verified GitHub CAS. Only fixed adapter may repin
    independent profile and start normal timers; no release authority.
    """
    require(type(recovery) is Journal,'recovery-resume-journal')
    p=verify_resume_ticket(raw,verify_independent_site,old_profile,manifest_sha)
    name='resume-'+p['ticket'];approval_sha=sha(raw)
    with recovery.lock() as j:
        if os.path.lexists(j.path/(name+'-terminal.json')):
            d=j._checked(name+'-terminal.json');i=j._checked(name+'-intent.json')
            require(d['approvalSha256']==i['approvalSha256']==approval_sha,'recovery-resume-resend')
            return d
        prior_intent=j._checked(name+'-intent.json') if os.path.lexists(j.path/(name+'-intent.json')) else None
        if prior_intent is not None:require(prior_intent['approval']==p and prior_intent['approvalSha256']==approval_sha,'recovery-resume-orphan')
        review=j._checked('review-'+p['restoreTicket']+'-complete.json');req=decode(review['reviewRequest'].encode('ascii'))
        stage=j._checked('v3-stage-'+p['v3Ticket']+'-terminal.json');complete=j._checked('v3-complete-'+p['v3Ticket']+'-terminal.json')
        root=stage['rootReceiptEnvelope'].encode('ascii');comp=complete['completionEnvelope'].encode('ascii')
        normal='normalLineageSha256' in req;rr=signed(root,v4.ROOT_PROTOCOL if normal else V3_ROOT,verify_normal_root);cc=signed(comp,v4.COMPLETE_PROTOCOL if normal else V3_COMPLETE,verify_normal_root)
        require(review['reviewRequestSha256']==stage['reviewRequestSha256']==complete['reviewRequestSha256']==p['reviewRequestSha256'] and req['profileSha256']==old_profile and req['newProfileSha256']==p['newProfileSha256'] and req['newCodeManifestSha256']==p['normalCodeManifestSha256'] and req['newBaselineSha256']==p['newBaselineSha256'] and req['newBuilderTreeSha']==p['newBuilderTreeSha'] and sha(root)==p['rootReceiptSha256']==cc['rootReceiptSha256'] and sha(comp)==p['activationCompleteSha256'] and cc['ackSha256']==p['ackSha256'] and rr['ticket']==cc['ticket']==p['v3Ticket'] and cc['releaseAuthority'] is False and rr['releaseAuthority'] is False,'recovery-resume-lineage')
        at=prior_intent['claimedAt'] if prior_intent is not None else clock();require(type(at) is int and p['approvedAt']<=at<p['expiresAt'],'recovery-resume-expired')
        previous=[x for x in j.path.glob('resume-*-intent.json') if matches(TICKET,x.name.removeprefix('resume-').removesuffix('-intent.json'))]
        for prev in previous:
            if prev.name==name+'-intent.json':continue
            i=j._checked(prev.name);require(i['approval']['v3Ticket']!=p['v3Ticket'] and os.path.lexists(j.path/prev.name.replace('-intent.json','-terminal.json')),'recovery-resume-attempt-preserved')
        if prior_intent is None:
            require(verify_current(p,rr,cc) is True,'recovery-resume-current')
            j._write(name+'-intent.json',{'approval':p,'approvalSha256':approval_sha,'claimedAt':at,'releaseAuthority':False},exclusive=True)
            repin_and_start(p,rr,cc)
        require(verify_new(p,rr,cc) is True,'recovery-resume-readback')
        finished=clock();require(type(finished) is int and finished>=at,'recovery-resume-clock')
        d={'kind':'recovery-root-resume-v1','profileSha256':p['newProfileSha256'],'oldProfileSha256':old_profile,'codeManifestSha256':manifest_sha,'ticket':p['ticket'],'v3Ticket':p['v3Ticket'],'restoreTicket':p['restoreTicket'],'reviewRequestSha256':p['reviewRequestSha256'],'rootReceiptSha256':p['rootReceiptSha256'],'activationCompleteSha256':p['activationCompleteSha256'],'approvalSha256':approval_sha,'claimedAt':at,'finishedAt':finished,'state':'executor-resumed-no-release','releaseAuthority':False}
        j._write(name+'-terminal.json',d,exclusive=True);return d
