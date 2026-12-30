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
