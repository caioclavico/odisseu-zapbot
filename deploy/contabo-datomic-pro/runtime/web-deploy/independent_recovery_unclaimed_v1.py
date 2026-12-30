"""Distinct read-only expiry receipt for ordinary typed recovery.
An expired owner ticket can never initiate a physical or metadata change.
Only authenticated exact absence permits a later explicit owner renewal.
"""
import os
from plan_contract import canonical,decode,require,sha,matches,HEX64,TICKET
from independent_recovery_v1 import PROTOCOL,NORMAL_PROTOCOL,ROOT_PROTOCOL,NORMAL_ROOT_PROTOCOL,signed,verify_ticket,verify_failed,observation
from repeated_recovery_v3 import PROTOCOL as V3,ACK_PROTOCOL as V3_ACK,ROOT_PROTOCOL as V3_ROOT,COMPLETE_PROTOCOL as V3_COMPLETE,approval as approval3
from normal_prior_restore_v4 import PROTOCOL as V4,ACK_PROTOCOL as V4_ACK,ROOT_PROTOCOL as V4_ROOT,COMPLETE_PROTOCOL as V4_COMPLETE,approval as approval4
from independent_recovery_reconcile_v1 import RESUME_PROTOCOL,verify_resume_ticket
from independent_recovery_machine_v1 import envelope,MAX
from independent_recovery_root_v1 import emit
from release_transport import read
FAILURE={'failedReleaseTicket','failedReleaseSha256','planSha256','candidateProofSha256'}
def phase_pin(p):
    domain=p['protocol'];action=p.get('action')
    if domain in (PROTOCOL,NORMAL_PROTOCOL) and action in ('diagnose','restore-prior'):return action,('diagnosis-' if action=='diagnose' else 'restore-')+p['ticket']
    if domain in (V3,V4):return 'review','v3-stage-'+p['ticket']
    if domain in (V3_ACK,V4_ACK):return 'activate','v3-complete-'+p['ticket']
    if domain==RESUME_PROTOCOL:return 'resume','resume-'+p['ticket']
    return None,None
def pending_unclaimed(j,raw,clock):
    p=decode(decode(raw)['payload'].encode('ascii'));phase,name=phase_pin(p)
    if phase is None or type(p.get('expiresAt')) is not int or clock()<p['expiresAt']:return False
    require(matches(TICKET,p['ticket']),'recovery-unclaimed-ticket')
    with j.lock():return not any(os.path.lexists(j.path/(name+'-'+n+'.json')) for n in ('intent','terminal'))
def receipt(j,normal,enrollment,raw,verify_site,verify_root,normal_site,normal_root,observe,resume_adapter,clock,normal_unclaimed):
    unchecked=decode(decode(raw)['payload'].encode('ascii'));phase,name=phase_pin(unchecked);t=unchecked['ticket'];require(phase is not None and matches(TICKET,t),'recovery-unclaimed-phase')
    owner_sha=sha(raw);domain=unchecked['protocol']
    p=verify_ticket(raw,verify_site,enrollment) if phase in ('diagnose','restore-prior') else verify_resume_ticket(raw,verify_site,enrollment.profile_sha,enrollment.manifest_sha) if phase=='resume' else signed(raw,domain,normal_site)
    require(clock()>=p['expiresAt'] and p['releaseAuthority'] is False,'recovery-unclaimed-expiry')
    key='unclaimed-'+phase+'-'+t+'-'+owner_sha+'.json'
    with j.lock():
        require(not any(os.path.lexists(j.path/(name+'-'+n+'.json')) for n in ('intent','terminal')),'recovery-unclaimed-claimed')
        if os.path.lexists(j.path/key):return j._checked(key)
        q=None;root_sha=None;complete_sha=None
        if phase in ('diagnose','restore-prior'):
            with normal.lock():
                f,c=verify_failed(p,normal);obs=observation(observe(p,f,c));require(obs['classification']!='unknown' and verify_failed(p,normal)==(f,c),'recovery-unclaimed-physical')
                if phase=='restore-prior':
                    root_domain=NORMAL_ROOT_PROTOCOL if domain==NORMAL_PROTOCOL else ROOT_PROTOCOL
                    hits=[]
                    for path in j.path.glob('diagnosis-*-terminal.json'):
                        record=j._checked(path.name)
                        if record['envelopeSha256']==p['diagnosisReceiptSha256']:
                            raw_diag=record['envelope'].encode('ascii');require(sha(raw_diag)==p['diagnosisReceiptSha256'],'recovery-unclaimed-diagnosis-digest');hits.append(signed(raw_diag,root_domain,verify_root))
                    require(len(hits)==1 and hits[0]['state']=='diagnosed-no-release' and hits[0]['kind']=='root-independent-recovery-diagnosis-v1' and hits[0]['releaseAuthority'] is False and hits[0]['observation']==obs and obs['classification']=='same-holder-frozen' and all(hits[0][k]==p[k] for k in FAILURE|{'profileSha256','parentRootReceiptSha256','codeManifestSha256'}) and all(hits[0][k]==p[k] for k in ('normalLineageSha256','normalPriorReleaseReceiptSha256') if k in p),'recovery-unclaimed-restore-evidence')
                    for path in j.path.glob('restore-*-intent.json'):
                        require(j._checked(path.name)['approval']['failedReleaseSha256']!=p['failedReleaseSha256'],'recovery-unclaimed-other-restore')
                evidence=sha(canonical({'phase':phase,'ownerEnvelopeSha256':owner_sha,'failure':{k:p[k] for k in FAILURE},'physicalEvidenceSha256':obs['physicalEvidenceSha256'],'releaseAuthority':False}));pins=p
        else:
            # Resolve exactly one immutable review from the original restore
            # receipt. No external path or selector from an opaque ticket.
            found=[]
            for path in j.path.glob('review-*-complete.json'):
                r=j._checked(path.name);req=decode(r['reviewRequest'].encode('ascii'))
                if r['profileSha256']!=enrollment.profile_sha:continue
                if phase=='review' and all(p.get(k)==req[k] for k in req):found.append((r,req))
                elif phase=='activate' and p.get('oldProfileSha256')==req['profileSha256'] and p.get('newProfileSha256')==req['newProfileSha256']:found.append((r,req))
                elif phase=='resume' and p['reviewRequestSha256']==r['reviewRequestSha256']:found.append((r,req))
            require(len(found)==1,'recovery-unclaimed-review-ambiguous');r,req=found[0];q=r['reviewRequestSha256'];pins=req
            normal_domain='normalLineageSha256' in req
            if phase=='review':
                (approval4 if normal_domain else approval3)(raw,normal_site,p['approvedAt']);evidence=normal_unclaimed(q,raw,phase)
            elif phase=='activate':
                rr=j._checked('v3-stage-'+t+'-terminal.json');root_sha=sha(rr['rootReceiptEnvelope'].encode('ascii'));require(rr['reviewRequestSha256']==q and p['rootReceiptSha256']==root_sha,'recovery-unclaimed-activate-stage')
                evidence=normal_unclaimed(q,raw,phase)
            else:
                rr=j._checked('v3-stage-'+p['v3Ticket']+'-terminal.json');cc=j._checked('v3-complete-'+p['v3Ticket']+'-terminal.json');root_sha=sha(rr['rootReceiptEnvelope'].encode('ascii'));complete_sha=sha(cc['completionEnvelope'].encode('ascii'))
                root=signed(rr['rootReceiptEnvelope'].encode('ascii'),V4_ROOT if normal_domain else V3_ROOT,normal_root);comp=signed(cc['completionEnvelope'].encode('ascii'),V4_COMPLETE if normal_domain else V3_COMPLETE,normal_root)
                require(rr['reviewRequestSha256']==cc['reviewRequestSha256']==q and root_sha==p['rootReceiptSha256'] and complete_sha==p['activationCompleteSha256'] and comp['ackSha256']==p['ackSha256'] and p['newProfileSha256']==req['newProfileSha256'] and p['normalCodeManifestSha256']==req['newCodeManifestSha256'] and p['newBaselineSha256']==req['newBaselineSha256'] and p['newBuilderTreeSha']==req['newBuilderTreeSha'] and root['ticket']==comp['ticket']==p['v3Ticket'] and root['releaseAuthority'] is False and comp['releaseAuthority'] is False and root['oldProfileSha256']==req['profileSha256'] and root['newProfileSha256']==req['newProfileSha256'] and comp['parentRootReceiptSha256']==req['parentRootReceiptSha256'] and resume_adapter.verify_current(p,root,comp) is True,'recovery-unclaimed-resume-physical')
                evidence=sha(canonical({'phase':phase,'ownerEnvelopeSha256':owner_sha,'rootReceiptSha256':root_sha,'activationCompleteSha256':complete_sha,'newProfileSha256':p['newProfileSha256'],'normalTimersPaused':True,'releaseAuthority':False}))
        at=clock();require(at>=p['expiresAt'] and matches(HEX64,evidence),'recovery-unclaimed-evidence')
        data={'kind':'recovery-root-unclaimed-v1','profileSha256':enrollment.profile_sha,'codeManifestSha256':enrollment.manifest_sha,'ticket':t,'phase':phase,'ownerEnvelopeSha256':owner_sha,'reviewRequestSha256':q,'rootReceiptSha256':root_sha,'activationCompleteSha256':complete_sha,'observedAt':at,'noClaimEvidenceSha256':evidence,'releaseAuthority':False,**{k:pins[k] for k in FAILURE}}
        j._write(key,data,True);return data
def cycle(j,normal,enrollment,raw,key,verify_site,verify_root,normal_site,normal_root,observe,resume_adapter,clock,outbox,normal_unclaimed,owner_uid=0):
    data=receipt(j,normal,enrollment,raw,verify_site,verify_root,normal_site,normal_root,observe,resume_adapter,clock,normal_unclaimed)
    emit(outbox,'recovery-unclaimed',envelope('recovery-unclaimed',data,key,clock()),owner_uid)
    return 'RECOVERY_EXPIRED_UNCLAIMED_NO_RELEASE'
