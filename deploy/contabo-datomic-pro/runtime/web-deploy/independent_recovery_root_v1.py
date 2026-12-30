"""Fixed independent root diagnosis coordinator. It never invokes normal
release, systemctl or a physical mutation. Outbox can only contain signed
root heartbeat or a verified durable diagnosis.
"""
import os,stat,tempfile
from plan_contract import canonical,decode,require,matches,sha,TICKET,HEX64
from independent_recovery_machine_v1 import envelope,MAX
from independent_recovery_v1 import diagnose,restore,verify_ticket,signed,ROOT_PROTOCOL,NORMAL_ROOT_PROTOCOL,NORMAL_PROTOCOL
from candidate_builder import sync
from release_transport import read

def emit(outbox,route,raw,uid=0):
    s=outbox.lstat();require(outbox.resolve()==outbox and stat.S_ISDIR(s.st_mode) and s.st_uid==uid and stat.S_IMODE(s.st_mode)==0o755 and route in ('heartbeat-root','receipt','progress','review-ready','review-stage','review-complete','resume','normal-advance','checkpoint-ready','checkpoint-stage','checkpoint-complete','checkpoint-resume','checkpoint-unclaimed','recovery-unclaimed'),'independent-root-outbox')
    fd,tmp=tempfile.mkstemp(prefix='.root-',dir=outbox)
    try:
        with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fchmod(f.fileno(),0o444);os.fsync(f.fileno())
        os.replace(tmp,outbox/(route+'.json'));sync(outbox)
    finally:
        if os.path.lexists(tmp):os.unlink(tmp)

def cycle(recovery,normal,enrollment,verify_site,key,verify_root,observe,inbox,outbox,*,transport_uid,clock,owner_uid=0,restore_adapter=None):
    public={'profileSha256':enrollment.profile_sha,'codeManifestSha256':enrollment.manifest_sha,'releaseAuthority':False}
    emit(outbox,'heartbeat-root',envelope('heartbeat-root',{'kind':'recovery-root-heartbeat-v1',**public,'parentRootReceiptSha256':enrollment.parent_root_sha,**({'normalLineageSha256':enrollment.normal_lineage_sha,'normalPriorReleaseReceiptSha256':enrollment.normal_prior_sha} if enrollment.normal_lineage_sha else {})},key,clock()),owner_uid)
    s=inbox.lstat();require(inbox.resolve()==inbox and stat.S_ISDIR(s.st_mode) and s.st_uid==transport_uid and stat.S_IMODE(s.st_mode)==0o700,'independent-root-inbox')
    rows=list(inbox.iterdir());require(len(rows)<=1,'independent-root-ambiguous-ticket')
    if not rows:return 'RECOVERY_IDLE_NO_RELEASE'
    path=rows[0];ticket=path.name.removesuffix('.json')
    require(path.name==ticket+'.json' and matches(TICKET,ticket),'independent-root-ticket-name')
    raw=read(path,(transport_uid,),(0o600,),MAX)
    p=verify_ticket(raw,verify_site,enrollment)
    require(p['ticket']==ticket,'independent-root-ticket-pin')
    if p['action']=='diagnose':
        receipt=diagnose(recovery,normal,raw,verify_site,enrollment,observe,clock,key.sign,verify_root)
    elif p['action']=='restore-prior' and restore_adapter is not None:
        def progress(data):emit(outbox,'progress',envelope('progress',data,key,clock()),owner_uid)
        receipt=restore(recovery,normal,raw,verify_site,enrollment,observe,restore_adapter,clock,key.sign,verify_root,progress)
    else:raise ValueError('recovery-action-not-installed')
    row=signed(receipt,NORMAL_ROOT_PROTOCOL if p['protocol']==NORMAL_PROTOCOL else ROOT_PROTOCOL,verify_root)
    require(row['ticket']==ticket and row['releaseAuthority'] is False,'independent-root-receipt')
    emit(outbox,'receipt',envelope('receipt',{'kind':'recovery-root-receipt-v1',**public,'receiptEnvelope':receipt.decode('ascii')},key,clock()),owner_uid)
    return 'RECOVERY_RESULT_RECORDED_NO_RELEASE' if p['action']=='restore-prior' else 'RECOVERY_DIAGNOSIS_RECORDED_NO_RELEASE'
