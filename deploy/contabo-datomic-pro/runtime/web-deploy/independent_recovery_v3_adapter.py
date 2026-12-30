"""Fixed normal V3 adapter: normal root key and exact owner signatures remain
under normal reviewed source. No arbitrary module, call or path from ticket."""
from repeated_recovery_entry_v3 import review,adjudicate,activate_review,read,review_path,stage_path
from candidate_builder import exclusive,sync
from plan_contract import decode,require,matches,sha,HEX64,TICKET
from machine_v2 import forwardable
import time
import normal_prior_restore_entry_v4 as v4
from normal_prior_restore_v4 import PROTOCOL as V4,ACK_PROTOCOL as V4_ACK

def prior_review(source,normal=False):
    return (v4.review if normal else review)(source)

def stage(request,ticket,raw):
    require(matches(HEX64,request) and matches(TICKET,ticket),'independent-v3-stage-pin')
    normal=decode(decode(raw)['payload'].encode('ascii'))['protocol']==V4
    dest=(v4.review_path if normal else review_path)(request)/'owner-approval.json';exclusive(dest,raw);sync(dest.parent)
    packet=(v4.adjudicate if normal else adjudicate)(request,sha(raw)).encode('ascii')
    forwardable('release/prior-recovery-v4-stage' if normal else 'release/prior-recovery-v3-stage',packet,int(time.time()))
    d=decode(decode(packet)['data'].encode('ascii'),131072)
    return {'rootReceiptEnvelope':d['receiptEnvelope'],'newBaselineEnvelope':d['newBaselineEnvelope']}

def activate(request,ticket,raw):
    require(matches(HEX64,request) and matches(TICKET,ticket),'independent-v3-activate-pin')
    dest=stage_path(ticket)/'owner-activation-ack.json';exclusive(dest,raw);sync(dest.parent)
    normal=decode(decode(raw)['payload'].encode('ascii'))['protocol']==V4_ACK
    packet=(v4.activate_review if normal else activate_review)(ticket,sha(raw)).encode('ascii')
    forwardable('release/prior-recovery-v4-complete' if normal else 'release/prior-recovery-v3-complete',packet,int(time.time()))
    d=decode(decode(packet)['data'].encode('ascii'),131072)
    return {'completionEnvelope':d['completionEnvelope']}

def recover_receipt(request,ticket,raw,phase):
    """Read original root durable result only; never invoke stage or activate."""
    require(matches(HEX64,request) and matches(TICKET,ticket) and phase in ('stage','complete'),'independent-v3-receipt-recovery')
    t=stage_path(ticket)
    if phase=='stage':
        require(read(t/'owner-approval.json')==raw,'independent-v3-orphan-approval')
        return {'rootReceiptEnvelope':read(t/'root-receipt.json').decode('ascii'),'newBaselineEnvelope':read(t/'new-baseline.json').decode('ascii')}
    require(read(t/'site-activation-ack.json')==raw,'independent-v3-orphan-ack')
    return {'completionEnvelope':read(t/'activation.complete').decode('ascii')}

def unclaimed_normal(request,raw,phase):
    """Verify exact expired ordinary root review/activation claim absence.
    Fixed read-only host adapter; no normal journal write or timer change."""
    import os
    from phase_journal import Journal
    from plan_contract import canonical
    import repeated_recovery_entry_v3 as v3
    import repeated_recovery_v3 as c3
    import normal_prior_restore_v4 as c4
    from prior_restore_reconciliation_v2 import signed
    from prior_restore_activation_v2 import stage_files
    from plan_contract import pinned_ed25519_verifier
    p=decode(decode(raw)['payload'].encode('ascii'));normal=p['protocol'] in (c4.PROTOCOL,c4.ACK_PROTOCOL);entry=v4 if normal else v3;contract=c4 if normal else c3;d=entry.review_path(request)
    oldraw,old,om,h,hcfg=entry.current();vs=pinned_ed25519_verifier(old['siteSPKI'],old['siteKeySha256']);vr=entry.verifier(entry.key('root-signing.der'));j=Journal(entry.BASE/'journal');t=entry.stage_path(p['ticket'])
    require(entry.clock()>=p['expiresAt'],'recovery-unclaimed-expired')
    with j.lock():
        req=decode(entry.read(d/'review.json'));require(sha(canonical(req))==request and req['profileSha256']==sha(oldraw),'recovery-unclaimed-reviewed-profile')
        if phase=='review':
            owner=contract.approval(raw,vs,p['approvedAt']);require(all(owner[k]==req[k] for k in contract.REQUEST) and not any(os.path.lexists(x) for x in (t,d/'owner-approval.json')) and not any(j.path.glob('*reconcile-*-intent.json')),'recovery-normal-review-claimed')
            root_sha=None
        else:
            require(phase=='activate','recovery-unclaimed-normal-phase');s=stage_files(t,0);a=contract.verify_activation_ack(raw,vs,s['root-receipt.json'],vr,s['owner-approval.json'],p['approvedAt'],s['new-baseline.json'],s['new-manifest.json'])
            require(a['oldProfileSha256']==sha(oldraw) and not any(os.path.lexists(t/n) for n in ('activation.intent','activation.complete','site-activation-ack.json','owner-activation-ack.json','old-epoch')),'recovery-normal-activate-claimed')
            root_sha=sha(s['root-receipt.json']);term=j._checked(('normal-reconcile-' if normal else 'repeat-reconcile-')+p['ticket']+'-terminal.json');require(term['envelopeSha256']==root_sha and term['envelope'].encode('ascii')==s['root-receipt.json'],'recovery-normal-stage-pin')
        authority=entry.parent(h);plan,links,live,stable=entry.observe(h,j,authority) if normal else entry.evidence(h,verified=authority)
        failed=j._checked('active.json');candidate=j._checked('candidate-pipeline-active.json')
        require(sha(canonical(failed))==req['failedReleaseSha256'] and sha(canonical(candidate))==req['candidateProofSha256'] and sha(canonical(plan))==req['planSha256'] and contract.recovery_digest(links)==req['recoveryEvidenceSha256'],'recovery-normal-unclaimed-evidence')
        return sha(canonical({'phase':phase,'ownerEnvelopeSha256':sha(raw),'reviewRequestSha256':request,'rootReceiptSha256':root_sha,'physicalEvidenceSha256':stable,'current':live['identity'],'releaseAuthority':False}))
