"""Fixed root/transport entry; no installer or live configuration implied."""
import os,sys,stat,pathlib,hashlib,json,re
CODE=pathlib.Path('/opt/odisseu-independent-recovery-code-v1')
BASE=pathlib.Path('/opt/odisseu-independent-recovery-v1')
CONFIG=pathlib.Path('/etc/odisseu-independent-recovery-v1')
OUT=pathlib.Path('/run/odisseu-independent-recovery-public')
IN=pathlib.Path('/var/lib/odisseu-independent-recovery-transport')
NORMAL=pathlib.Path('/opt/odisseu-contabo-sealed-release-v2')
NORMAL_CODE=pathlib.Path('/opt/odisseu-contabo-release-code-v2')

def need(v):
    if not v:raise ValueError('independent-recovery-entry-refused')
def sha(b):return hashlib.sha256(b).hexdigest()
def read0(path,uid,mode,limit=1024*1024):
    need(path.resolve()==path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_uid==uid and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==mode and 0<s.st_size<=limit)
        b=f.read(limit+1);need(len(b)==s.st_size);return b
def decode0(b):
    x=json.loads(b);need(json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')==b);return x
def verify_code(pin):
    raw=read0(CODE/'manifest.json',0,0o444,65536);need(sha(raw)==pin);m=decode0(raw)
    need(set(m)=={'protocol','files'} and m['protocol']=='odisseu-independent-recovery-code-v1' and type(m['files']) is dict and set(m['files'])|{'manifest.json'}=={p.name for p in CODE.iterdir()} and 'independent_recovery_entry_v1.py' in m['files'])
    for file,digest in m['files'].items():need(re.fullmatch('[a-z][a-z0-9_]*\\.py',file) and sha(read0(CODE/file,0,0o444))==digest)
    for d in (CODE,CONFIG):
        s=d.lstat();need(d.resolve()==d and stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022)
def transition_lineage(receipt,domain):
    # Input is the independently verified current normal root receipt.
    # Parent archive verification has checked the exact old normal
    # lineage; keep old pins during delayed independent resume.
    from normal_prior_restore_v4 import ROOT_PROTOCOL as V4
    from healthy_checkpoint_v5 import ROOT_PROTOCOL as V5
    if domain not in (V4,V5):return None,None
    a=receipt['normalLineageSha256'];b=receipt['normalPriorReleaseReceiptSha256']
    need(all(re.fullmatch('[a-f0-9]{64}',v) for v in (a,b)))
    if a==sha(b'[]'):
        need(domain==V5 and b==receipt['parentRootReceiptSha256'] and receipt['oldBaselineSeedSha256']==receipt['oldBaselineSha256'])
        return None,None
    need(b!=receipt['parentRootReceiptSha256']);return a,b
def reviewed_owner(record,normal_site):
    # The complete lineage has already been independently verified by
    # parent_chain. Extract provenance only from the exact signed owner body,
    # including the new maintenance/code-only epochs that did not publish.
    from healthy_checkpoint_v5 import PROTOCOL as V5
    from repeated_recovery_v3 import PROTOCOL as V3
    from normal_prior_restore_v4 import PROTOCOL as V4
    from recovery_bootstrap_v4 import PROTOCOL as BOOT
    from recovery_bootstrap_cold_v4 import PROTOCOL as COLD_BOOT
    from runtime_incident_transition_v1 import PROTOCOL as INCIDENT
    from executor_code_transition_v1 import PROTOCOL as CODE_ONLY
    from executor_code_runtime_reconcile_v1 import PROTOCOL as RECONCILE_CODE
    from coherent_frozen_host_upgrade_v2 import PROTOCOL as COHERENT
    from coherent_frozen_repair_v1 import PROTOCOL as REPAIR
    from emergency_frozen_authority_v1 import PROTOCOL as EMERGENCY,OWNER as EMERGENCY_OWNER
    from prior_restore_reconciliation_v2 import PROTOCOL as V2,signed
    from plan_contract import decode,require,matches,HEX40
    approval_raw=record['approvalEnvelope'].encode('ascii');owner=decode(decode(approval_raw)['payload'].encode('ascii'))
    require(owner['protocol'] in (V2,V3,V4,BOOT,COLD_BOOT,V5,INCIDENT,CODE_ONLY,RECONCILE_CODE,COHERENT,REPAIR,EMERGENCY) and signed(approval_raw,EMERGENCY_OWNER if owner['protocol']==EMERGENCY else owner['protocol'],normal_site)==owner and matches(HEX40,owner.get('reviewedExecutorSourceSha' if owner['protocol']==EMERGENCY else 'reviewedSourceSha')),'independent-reviewed-source')
    return owner
def main():
    need(sys.flags.isolated and sys.dont_write_bytecode and len(sys.argv)==2 and sys.argv[1] in ('root','transport') and pathlib.Path(__file__).resolve()==CODE/'independent_recovery_entry_v1.py')
    public=decode0(read0(CONFIG/'transport-profile.json',0,0o444,8192))
    need(set(public) in ({'protocol','profileSha256','codeManifestSha256','mode'},{'protocol','profileSha256','codeManifestSha256','mode','previousProfileSha256'}) and public['mode'] in ('diagnosis-only','diagnosis-and-prior-restore','full-recovery') and public['protocol']=='odisseu-contabo-independent-recovery-service-v1' and all(re.fullmatch('[a-f0-9]{64}',public[k]) for k in ('profileSha256','codeManifestSha256')))
    verify_code(public['codeManifestSha256']);sys.path.insert(0,str(CODE))
    from cryptography.hazmat.primitives.serialization import load_der_private_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    import time,pwd
    clock=lambda:int(time.time())
    if sys.argv[1]=='transport':
        need(os.geteuid()!=0)
        from release_transport import read
        from independent_recovery_transport_v1 import cycle
        cred=pathlib.Path(os.environ['CREDENTIALS_DIRECTORY'])
        key=load_der_private_key(read(cred/'transport-key',(0,os.getuid()),(0o400,0o440),256),None)
        token=read(cred/'site-token',(0,os.getuid()),(0o400,0o440),512).decode('ascii')
        need(isinstance(key,Ed25519PrivateKey));actions=('diagnose',) if public['mode']=='diagnosis-only' else ('diagnose','restore-prior') if public['mode']=='diagnosis-and-prior-restore' else ('diagnose','restore-prior','full-recovery');print(cycle(key,token,public['profileSha256'],public['codeManifestSha256'],OUT,IN,clock=clock,actions=actions,previous_profile=public.get('previousProfileSha256')),flush=True);return
    need(os.geteuid()==0)
    from plan_contract import decode,require,pinned_ed25519_verifier
    from prior_restore_activation_v2 import manifest
    from repeated_recovery_archive_v3 import parent_chain
    from prior_restore_host_v2 import module_from
    from independent_recovery_v1 import Enrollment
    from independent_recovery_root_v1 import cycle
    from independent_recovery_host_v1 import observe
    from phase_journal import Journal
    p=decode(read0(BASE/'enrollment.json',0,0o400,32768))
    require(set(p)=={'protocol','profileSha256','codeManifestSha256','parentRootReceiptSha256','normalCodeManifestSha256','normalRootSPKI','normalRootPin','siteSPKI','sitePin','mode'} and p['protocol']=='odisseu-contabo-independent-recovery-enrollment-v1' and p['mode']==public['mode'] and p['profileSha256']==public['profileSha256'] and p['codeManifestSha256']==public['codeManifestSha256'],'independent-root-enrollment')
    normal=read0(NORMAL/'profile.json',0,0o400,32768);np=decode(normal)
    nm=read0(NORMAL_CODE/'manifest.json',0,0o444,65536)
    require(sha(nm)==p['normalCodeManifestSha256'],'independent-normal-profile')
    changed=sha(normal)!=p['profileSha256'];require(not changed or p['mode']=='full-recovery','independent-normal-profile-transition')
    manifest(nm,NORMAL_CODE,0)
    normal_site=pinned_ed25519_verifier(np['siteSPKI'],np['siteKeySha256'])
    normal_root=pinned_ed25519_verifier(p['normalRootSPKI'],p['normalRootPin'])
    from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
    import base64
    bk=load_der_private_key(read0(NORMAL/'identity'/'baseline-signing.der',0,0o600,256),None);need(isinstance(bk,Ed25519PrivateKey))
    der=bk.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo);bp=base64.b64encode(der).decode('ascii');bpin=sha(der)
    parent=parent_chain(NORMAL,NORMAL,normal_site,normal_root,full=False,installed_manifest=nm,baseline_public=bp,baseline_pin=bpin)
    if not changed and np.get('recoveryProtocol')=='emergency-witness-image-v1':
        from emergency_frozen_resume_guard_v1 import require_resumed
        require_resumed(NORMAL,np,normal_site,normal_root,p)
    if not changed and np.get('recoveryProtocol')=='coherent-frozen-repair-v1':
        from coherent_frozen_repair_resume_guard_v1 import require_resumed
        require_resumed(NORMAL,np,normal_site,normal_root,p)
    if not changed and np.get('recoveryProtocol')=='coherent-frozen-host-upgrade-v2':
        from coherent_frozen_resume_guard_v2 import require_resumed
        require_resumed(NORMAL,np,normal_site,normal_root,p)
    if not changed and np.get('recoveryProtocol')=='runtime-incident-v1':
        from runtime_incident_resume_guard_v1 import require_resumed
        require_resumed(NORMAL,np,normal_site,normal_root,p)
    if not changed and np.get('recoveryProtocol')=='executor-code-runtime-reconcile-v1':
        from executor_code_runtime_resume_guard_v1 import require_resumed
        require_resumed(NORMAL,np,normal_site,normal_root,p)
    if not changed and np.get('recoveryProtocol')=='executor-code-v1':
        from executor_code_resume_guard_v1 import require_resumed
        require_resumed(NORMAL,np,normal_site,normal_root,p)
    if not changed:
        require(parent['profileSha256']==p['profileSha256'] and parent['rootReceiptSha256']==p['parentRootReceiptSha256'],'independent-normal-parent')
    else:
        from repeated_recovery_v3 import ROOT_PROTOCOL,signed
        from normal_prior_restore_v4 import ROOT_PROTOCOL as V4_ROOT
        from healthy_checkpoint_v5 import ROOT_PROTOCOL as V5_ROOT
        current=decode(read0(NORMAL/'prior-recovery.json',0,0o400,131072),131072)
        root_raw=current['rootReceiptEnvelope'].encode('ascii');domain=decode(decode(root_raw)['payload'].encode('ascii'))['protocol'];require(domain in (ROOT_PROTOCOL,V4_ROOT,V5_ROOT),'independent-normal-transition-domain');rr=signed(root_raw,domain,normal_root)
        require(rr['oldProfileSha256']==p['profileSha256'] and rr['parentRootReceiptSha256']==p['parentRootReceiptSha256'] and rr['newProfileSha256']==sha(normal) and rr['normalCodeManifestSha256' if domain==V5_ROOT else 'newCodeManifestSha256']==sha(nm) and parent['rootReceiptSha256']==sha(current['rootReceiptEnvelope'].encode('ascii')),'independent-normal-transition-parent')
    config=read0(NORMAL/'host-profile.json',0,0o400);require(sha(config)==np['hostProfileSha256'],'independent-host-profile')
    mod=module_from(NORMAL/'admitted_host_v2.py',np['evidenceSha256'],'independent_recovery_host');host=mod.Host(NORMAL,np,decode(config));host.check_code()
    site=pinned_ed25519_verifier(p['siteSPKI'],p['sitePin'])
    key=load_der_private_key(read0(BASE/'identity'/'root-signing.der',0,0o600,256),None);require(isinstance(key,Ed25519PrivateKey),'independent-root-key')
    def verify_root(b,s):
        try:key.public_key().verify(s,b);return True
        except Exception:return False
    from independent_epoch_journal_v1 import open_epoch,prior_for_resume
    j=open_epoch(BASE,p['profileSha256'],p['parentRootReceiptSha256'],p['codeManifestSha256'],previous=public.get('previousProfileSha256'),activation=parent['activationCompleteSha256'] if not changed and public.get('previousProfileSha256') else None)
    # A prior epoch remains read-only for exact durable resume re-emission,
    # even after both independent configs switched. Normal new jobs always
    # use the new profile journal and never scan older receipt histories.
    from release_transport import read as mailbox_read
    uid=pwd.getpwnam('odisseu-recovery-v1-transport').pw_uid;require(uid>0,'independent-transport-uid')
    old_pending=list(IN.iterdir());require(len(old_pending)<=1,'independent-root-mailbox-ambiguous')
    if not changed and public.get('previousProfileSha256') and old_pending and old_pending[0].name.startswith(('resume-','checkpoint-resume-')):
        pending_raw=mailbox_read(old_pending[0],(uid,),(0o600,),65536);pb=decode(decode(pending_raw)['payload'].encode('ascii'))
        if pb.get('oldProfileSha256')==public['previousProfileSha256']:
            g=decode(read0(NORMAL/'prior-recovery.json',0,0o400,131072),131072);rr=decode(decode(g['rootReceiptEnvelope'].encode('ascii'))['payload'].encode('ascii'))
            require(rr['oldProfileSha256']==public['previousProfileSha256'] and rr['newProfileSha256']==p['profileSha256'],'independent-epoch-current-transition')
            j=prior_for_resume(BASE,p['profileSha256'],public['previousProfileSha256'],p['codeManifestSha256'],parent['rootReceiptSha256'],rr['parentRootReceiptSha256'],pending_raw,site)
    normal_j=Journal(NORMAL/'journal')
    lineage=None;lineage_sha=None;normal_prior=None;active=None;checkpoint_transition=False
    if changed:
        checkpoint_transition=domain==V5_ROOT
        lineage_sha,normal_prior=transition_lineage(rr,domain)
    if not changed:
        from normal_release_lineage_v4 import verify_chain,advance_event
        with normal_j.lock():
            active=normal_j._checked('active.json') if os.path.lexists(normal_j.path/'active.json') else None
            if active is not None and active['state']!='failed-preserved':
                print('INDEPENDENT_NORMAL_EXECUTOR_BUSY_NO_RELEASE',flush=True);return
            lineage=verify_chain(NORMAL,normal_j,p['profileSha256'],parent,bp,bpin,failed=active)
        if lineage['edges']:
            from independent_recovery_machine_v1 import envelope
            from independent_recovery_root_v1 import emit
            data=advance_event(lineage,parent,p['codeManifestSha256']);emit(OUT,'normal-advance',envelope('normal-advance',data,key,clock()))
            lineage_sha=lineage['normalLineageSha256'];normal_prior=lineage['normalPriorReleaseReceiptSha256']
    enrollment=Enrollment(p['profileSha256'],p['parentRootReceiptSha256'],p['codeManifestSha256'],lineage_sha,normal_prior)
    uid=pwd.getpwnam('odisseu-recovery-v1-transport').pw_uid;require(uid>0,'independent-transport-uid')
    observer=lambda q,f,c:observe(host,q,f,c)
    # Expired exact owner phase: independently prove no durable claim;
    # never dispatch an expired ticket to a mutating adapter.
    from independent_recovery_unclaimed_v1 import pending_unclaimed,cycle as unclaimed_cycle
    rows=list(IN.iterdir());require(len(rows)<=1,'independent-root-mailbox-ambiguous')
    if rows:
        from release_transport import read as mailbox_read
        raw_ticket=mailbox_read(rows[0],(uid,),(0o600,),65536)
        if pending_unclaimed(j,raw_ticket,clock):
            from independent_recovery_v3_adapter import unclaimed_normal
            from independent_recovery_resume_adapter_v1 import ResumeAdapter
            from independent_recovery_machine_v1 import envelope
            from independent_recovery_root_v1 import emit
            public={'profileSha256':enrollment.profile_sha,'codeManifestSha256':enrollment.manifest_sha,'releaseAuthority':False}
            emit(OUT,'heartbeat-root',envelope('heartbeat-root',{'kind':'recovery-root-heartbeat-v1',**public,'parentRootReceiptSha256':enrollment.parent_root_sha,**({'normalLineageSha256':enrollment.normal_lineage_sha,'normalPriorReleaseReceiptSha256':enrollment.normal_prior_sha} if enrollment.normal_lineage_sha else {})},key,clock()))
            print(unclaimed_cycle(j,normal_j,enrollment,raw_ticket,key,site,verify_root,normal_site,normal_root,observer,ResumeAdapter(normal_site,normal_root),clock,OUT,unclaimed_normal),flush=True);return
    if p['mode']=='diagnosis-only':
        print(cycle(j,normal_j,enrollment,site,key,verify_root,observer,IN,OUT,transport_uid=uid,clock=clock),flush=True);return
    from independent_recovery_restore_v1 import FixedRestore
    restore_adapter=FixedRestore(host,parent,lineage if lineage is not None and lineage['edges'] else None)
    if p['mode']=='diagnosis-and-prior-restore':
        print(cycle(j,normal_j,enrollment,site,key,verify_root,observer,IN,OUT,transport_uid=uid,clock=clock,restore_adapter=restore_adapter),flush=True);return
    from independent_recovery_web_v1 import cycle as web_cycle
    from independent_recovery_v3_adapter import prior_review,stage,activate,recover_receipt
    from independent_recovery_resume_adapter_v1 import ResumeAdapter
    record=decode(read0(NORMAL/'prior-recovery.json',0,0o400,131072),131072)
    owner=reviewed_owner(record,normal_site)
    pending_checkpoint=any(f.name.startswith(('checkpoint-stage-','checkpoint-complete-','checkpoint-resume-')) for f in IN.iterdir())
    if pending_checkpoint or checkpoint_transition or (not changed and active is None and (len(lineage['edges'])>=8 or parent['depth']>=7)):
        from independent_healthy_checkpoint_v5 import cycle as checkpoint_cycle
        print(checkpoint_cycle(j,enrollment,key,site,normal_site,normal_root,IN,OUT,transport_uid=uid,clock=clock,normal_profile=sha(normal),resume_adapter=ResumeAdapter(normal_site,normal_root)),flush=True);return
    print(web_cycle(j,normal_j,enrollment,site,key,verify_root,observer,restore_adapter,IN,OUT,transport_uid=uid,clock=clock,normal_profile=sha(normal),normal_manifest=sha(nm),normal_builder=np['builderTreeSha'],normal_source=owner['reviewedExecutorSourceSha'] if np.get('recoveryProtocol')=='emergency-witness-image-v1' else owner['reviewedSourceSha'],parent_activation=parent['activationCompleteSha256'],normal_site=normal_site,normal_root=normal_root,review_call=lambda source:prior_review(source,normal=bool(lineage and lineage['edges'])),stage_call=stage,activate_call=activate,resume_adapter=ResumeAdapter(normal_site,normal_root),receipt_recover=recover_receipt),flush=True)
if __name__=='__main__':
    try:main()
    except Exception as exc:print('INDEPENDENT_RECOVERY_REFUSED_PRESERVED',type(exc).__name__,flush=True);raise SystemExit(2)
