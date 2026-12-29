"""Owner-authorized bounded observation window, same live authority only.

No holder, image, release marker, controller or source mutation occurs here.
The only mutations are one writer enter, one freeze and one exact resume.
An ambiguous transition is preserved, never automatically replayed.
"""
from pathlib import Path
import time,os
from plan_contract import require,canonical,decode,sha,matches,HEX64
from candidate_builder import exclusive,sync
from preparation_bridge import directory,read_exact
from root_node_controls_v2 import counts

def _same(a,b):
    require(a['stable']==b['stable'] and b['witnessFresh'] is True and b['nodeRunning'] is True,
        'observation-window-authority-drift')
    return b

def _basis(w):
    b=w['bases']
    require(set(b)=={'pokemon','platform'} and all(type(v) is int and v>0 for v in b.values()) and
            matches(HEX64,w['witnessSha256']),'observation-window-witness')
    return b

def _empty(v,phase):
    counts(v,phase);require(v['activeReads']==v['activeWrites']==0 and v['admittedWrites']==v['completedWrites'],
        'observation-window-not-drained')
    return v

def observe_window(folder,*,authority,status,mutate,witness,scan,scan_terminal,clock=time.monotonic,pause=time.sleep,owner_uid=0):
    """Run a single explicit maintenance window. Never starts/restarts a holder.

    Callbacks are root-enrolled host code, not inputs from Site/artifact.
    authority() independently checks physical topology, source retirement,
    controller PID, writer/node/reader identities, original release marker,
    and current witness; witness() verifies a signed local frame. scan()
    returns exact native checkpoint. scan_terminal() proves whether a refused
    read-only subprocess has definitely terminated (or never launched).
    """
    root=Path(folder);directory(root.parent,owner_uid,0o700)
    require(not os.path.lexists(root),'observation-window-already-attempted')
    a=authority();require(a['ready'] is True and a['witnessFresh'] is True and a['nodeRunning'] is True,'observation-window-initial-ready')
    start=counts(status(),'open');initial=witness();_basis(initial)
    root.mkdir(mode=0o700);sync(root.parent)
    def put(n,obj):
        h=exclusive(root/n,canonical(obj));sync(root);return h
    put('intent.json',{'status':'OWNER_AUTHORIZED_SAME_AUTHORITY_OBSERVATION_WINDOW','authority':a['stable'],
        'initialWitness':initial,'initialCounters':start,'releaseAuthority':False})
    frozen=None;frozen_status=None;observation=None;error=None;resume_intent=False
    try:
        # One durable marker before each POST. Never repeat on timeout.
        _same(a,authority());counts(status(),'open')
        put('enter-intent.json',{'status':'WRITER_ENTER_ONCE','releaseAuthority':False})
        mutate('enter')
        deadline=clock()+45
        while True:
            v=counts(status())
            if v['phase']=='quiescent' and v['activeWrites']==0:break
            require(v['phase']=='draining' and clock()<deadline,'observation-window-drain-timeout');pause(.5)
        put('quiescent.json',v)
        _same(a,authority())
        put('freeze-intent.json',{'status':'WRITER_FREEZE_ONCE','releaseAuthority':False})
        mutate('freeze')
        deadline=clock()+90
        while True:
            v=counts(status(),'frozen')
            require(v['activeWrites']==0,'observation-window-write-after-freeze')
            if v['activeReads']==0:break
            require(clock()<deadline,'observation-window-read-drain-timeout');pause(.5)
        frozen_status=_empty(v,'frozen')
        # A post-drain witness must advance and then remain at the exact same
        # basis through another independent renewal. This avoids pinning a
        # stale frame published while admitted writes were still draining.
        deadline=clock()+20;prior=witness();_basis(prior)
        while True:
            w=witness();_basis(w)
            if w['witnessSha256']!=prior['witnessSha256']:
                if w['bases']==prior['bases']:
                    frozen=w;break
                prior=w
            require(clock()<deadline,'observation-window-witness-not-stable');pause(.5)
        _same(a,authority());require(_empty(status(),'frozen')==frozen_status,'observation-window-frozen-counters-drift')
        put('frozen.json',{'authority':a['stable'],'witness':frozen,'counters':frozen_status,'releaseAuthority':False})
        print('PROTECTED_NATIVE_WINDOW_FROZEN_SAME_AUTHORITY',flush=True)
        observation=scan()
        require(observation['checkpoint']['basis']==frozen['bases'],'observation-window-native-basis-drift')
        detail={'checkpoint':observation['checkpoint'],'nativeReceiptSha256':observation['receiptSha256'],'releaseAuthority':False}
        if 'snapshot' in observation:detail['snapshotSha256']=sha(canonical(observation['snapshot']))
        put('observation.json',detail)
    except Exception as exc:
        error=exc
        # No automatic recovery if enter/freeze uncertain, actual bases
        # drifted, or the scanner did not definitely exit. Never repeat POST.
        reason=str(exc)
        put('failure.json',{'status':'OBSERVATION_WINDOW_REFUSED_PRESERVED','reason':reason if reason in (
            'observation-window-authority-drift','observation-window-drain-timeout','observation-window-write-after-freeze',
            'observation-window-read-drain-timeout','observation-window-witness-not-stable','observation-window-frozen-counters-drift',
            'observation-window-native-basis-drift','admitted-native-scan') else type(exc).__name__,'releaseAuthority':False})
    if frozen is not None and (root/'frozen.json').is_file():
        # Resume the exact already-authoritative writer only when the frozen
        # basis, counters, markers, source and holder remain identical.
        # A failed native fresh-basis observation is contradictory even
        # if a later witness appears equal: preserve frozen for reconciliation.
        try:
            require(error is None or (str(error)!='observation-window-native-basis-drift' and scan_terminal() is True),
                    'observation-window-refusal-needs-reconciliation')
            _same(a,authority());require(witness()['bases']==frozen['bases'],'observation-window-resume-basis-drift')
            require(_empty(status(),'frozen')==frozen_status,'observation-window-resume-counters-drift')
            put('resume-intent.json',{'status':'RESUME_EXACT_SAME_WRITER_ONCE','frozenWitness':frozen,'releaseAuthority':False})
            resume_intent=True;mutate('resume')
            resumed=_same(a,authority());counts(status(),'open')
            require(resumed['ready'] is True,'observation-window-resume-ready')
            put('resume-complete.json',{'status':'SAME_AUTHORITY_WRITER_OPEN_READY','authority':a['stable'],'releaseAuthority':False})
            print('PROTECTED_NATIVE_WINDOW_SAME_AUTHORITY_RESUMED_READY',flush=True)
        except Exception as exc:
            put('resume-refusal.json',{'status':'OBSERVATION_WINDOW_RESUME_UNCONFIRMED_PRESERVED','resumeAttempted':resume_intent,
                'reason':str(exc) if str(exc) in ('observation-window-refusal-needs-reconciliation','observation-window-authority-drift',
                    'observation-window-resume-basis-drift','observation-window-resume-counters-drift','observation-window-resume-ready') else type(exc).__name__,
                'releaseAuthority':False})
            raise
    if error is not None:raise error
    require(observation is not None and (root/'resume-complete.json').is_file(),'observation-window-not-complete')
    rows=('intent.json','enter-intent.json','quiescent.json','freeze-intent.json','frozen.json','observation.json','resume-intent.json','resume-complete.json')
    put('window-complete.json',{'status':'PROTECTED_OBSERVATION_COMPLETE_SAME_AUTHORITY_NO_RELEASE',
        'receipts':{n:sha(read_exact(root/n,owner_uid,0o400,32768)) for n in rows},
        'nativeReceiptSha256':observation['receiptSha256'],'releaseAuthority':False})
    return observation

def verify_window_receipt(root,expected,native_receipt,owner_uid=0,*,checkpoint=None,snapshot=None):
    root=Path(root);directory(root,owner_uid,0o700)
    raw=read_exact(root/'window-complete.json',owner_uid,0o400,32768);r=decode(raw,32768)
    require(sha(raw)==expected and r['status']=='PROTECTED_OBSERVATION_COMPLETE_SAME_AUTHORITY_NO_RELEASE' and
        r['nativeReceiptSha256']==native_receipt and r['releaseAuthority'] is False and
        not (root/'failure.json').exists() and not (root/'resume-refusal.json').exists(),'observation-window-receipt')
    names=('intent.json','enter-intent.json','quiescent.json','freeze-intent.json','frozen.json','observation.json','resume-intent.json','resume-complete.json')
    require(set(r['receipts'])==set(names),'observation-window-receipt-inventory')
    for n in names:require(sha(read_exact(root/n,owner_uid,0o400,32768))==r['receipts'][n],'observation-window-receipt-pin')
    detail=decode(read_exact(root/'observation.json',owner_uid,0o400,32768))
    if checkpoint is not None:require(detail['checkpoint']==checkpoint,'observation-window-checkpoint-pin')
    if snapshot is not None:require(detail['snapshotSha256']==sha(canonical(snapshot)),'observation-window-snapshot-pin')
    return True

def reconcile_resume_readonly(root,*,expected_intent,authority,status,owner_uid=0):
    """If the single resume request lost its response, NEVER send another.
    A fresh independent guard may record only that the same writer is already
    open. This does not qualify the refused enrollment as successful.
    """
    root=Path(root);directory(root,owner_uid,0o700)
    require(not (root/'window-complete.json').exists() and not (root/'resume-complete.json').exists() and
        not (root/'resume-reconciled.json').exists(),'observation-window-reconcile-terminal')
    raw=read_exact(root/'intent.json',owner_uid,0o400,32768);r=decode(raw,32768)
    require(sha(raw)==expected_intent,'observation-window-reconcile-intent')
    require((root/'resume-intent.json').is_file() and (root/'resume-refusal.json').is_file(),'observation-window-reconcile-no-attempt')
    a=authority();require(a['stable']==r['authority'] and a['ready'] is True and a['witnessFresh'] is True and
        a['nodeRunning'] is True,'observation-window-reconcile-authority')
    counts(status(),'open')
    out={'status':'SAME_AUTHORITY_RESUME_ALREADY_OPEN_RECONCILED_NO_RELEASE','intentSha256':expected_intent,'releaseAuthority':False}
    exclusive(root/'resume-reconciled.json',canonical(out));sync(root);return out
