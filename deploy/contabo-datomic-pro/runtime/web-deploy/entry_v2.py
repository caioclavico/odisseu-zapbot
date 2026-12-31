"""Single fixed service entry for independently staged V2 role.

Requires root-owned activation/profile, exact code manifest and independent
host evidence code. Absence of any input refuses. No installation here.
"""
import os,sys,stat,pathlib,hashlib,json,re

CODE=pathlib.Path('/opt/odisseu-contabo-release-code-v2')
BASE=pathlib.Path('/opt/odisseu-contabo-sealed-release-v2')
CONFIG=pathlib.Path('/etc/odisseu-contabo-release-v2')
OUT=pathlib.Path('/run/odisseu-release-v2-public')
IN=pathlib.Path('/var/lib/odisseu-release-v2-transport')

def require0(value):
    if not value:raise ValueError('v2-entry-refused')
def read0(path,owner,mode,limit=1024*1024):
    require0(path.resolve()==path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno());require0(stat.S_ISREG(s.st_mode) and s.st_uid==owner and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==mode and 0<s.st_size<=limit)
        raw=f.read(limit+1);require0(len(raw)==s.st_size);return raw
def canon0(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def json0(raw):
    value=json.loads(raw);require0(canon0(value)==raw);return value
def sha0(raw):return hashlib.sha256(raw).hexdigest()
def verify_code(pin):
    raw=read0(CODE/'manifest.json',0,0o444,65536);require0(sha0(raw)==pin)
    manifest=json0(raw)
    require0(set(manifest)=={'protocol','files'} and manifest['protocol']=='odisseu-root-code-v2' and type(manifest['files']) is dict)
    actual={p.name for p in CODE.glob('*.py')}
    require0(set(manifest['files'])==actual and 'entry_v2.py' in actual and all(re.fullmatch('[a-z][a-z0-9_]*\\.py',n) for n in actual))
    for name,digest in manifest['files'].items():require0(sha0(read0(CODE/name,0,0o444))==digest)
    for d in (CODE,CONFIG):
        s=d.lstat();require0(d.resolve()==d and stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022)
def recovered_genesis_packet(base,p,profile_sha,verify,root_verify,baseline_public,baseline_pin,manifest_raw,independent_enrollment,uid=0):
    from plan_contract import decode
    from prior_restore_activation_v2 import activated_receipt
    if p.get('recoveryProtocol') in ('v3','v4','v4-bootstrap','v4-cold-bootstrap','v5-checkpoint','runtime-incident-v1','executor-code-v1','executor-code-runtime-reconcile-v1','coherent-frozen-host-upgrade-v2','coherent-frozen-repair-v1','emergency-witness-image-v1'):
        from repeated_recovery_archive_v3 import parent_chain
        from prior_restore_activation_v2 import exact
        from plan_contract import sha,require
        parents=parent_chain(base,base,verify,root_verify,uid,full=False,baseline_public=baseline_public,baseline_pin=baseline_pin,installed_manifest=manifest_raw)
        require(parents['profileSha256']==profile_sha and parents['depth']>=(1 if p['recoveryProtocol']=='v5-checkpoint' else 2),'v3-epoch-profile')
        record=decode(exact(base/'prior-recovery.json',uid,0o400))
        from prior_restore_reconciliation_v2 import signed
        from repeated_recovery_v3 import ROOT_PROTOCOL as V3_ROOT
        from normal_prior_restore_v4 import ROOT_PROTOCOL as V4_ROOT
        from recovery_bootstrap_v4 import ROOT_PROTOCOL as BOOT_ROOT
        from recovery_bootstrap_cold_v4 import ROOT_PROTOCOL as COLD_BOOT_ROOT
        from healthy_checkpoint_v5 import ROOT_PROTOCOL as CHECKPOINT_ROOT
        from runtime_incident_transition_v1 import ROOT as INCIDENT_ROOT
        from executor_code_transition_v1 import ROOT as CODE_ROOT
        from executor_code_runtime_reconcile_v1 import ROOT as RECONCILE_CODE_ROOT
        from coherent_frozen_transition_v2 import READY as COHERENT_ROOT
        from coherent_frozen_repair_transition_v1 import READY as REPAIR_ROOT
        from emergency_frozen_transition_v1 import READY as EMERGENCY_ROOT
        r=signed(record['rootReceiptEnvelope'].encode('ascii'),{'v3':V3_ROOT,'v4':V4_ROOT,'v4-bootstrap':BOOT_ROOT,'v4-cold-bootstrap':COLD_BOOT_ROOT,'v5-checkpoint':CHECKPOINT_ROOT,'runtime-incident-v1':INCIDENT_ROOT,'executor-code-v1':CODE_ROOT,'executor-code-runtime-reconcile-v1':RECONCILE_CODE_ROOT,'coherent-frozen-host-upgrade-v2':COHERENT_ROOT,'coherent-frozen-repair-v1':REPAIR_ROOT,'emergency-witness-image-v1':EMERGENCY_ROOT}[p['recoveryProtocol']],root_verify)
        require(p['parentRootReceiptSha256']==r['parentRootReceiptSha256'] and p['parentActivationCompleteSha256']==r['parentActivationCompleteSha256'] and r['newNormalCodeManifestSha256' if p['recoveryProtocol'] in ('runtime-incident-v1','executor-code-v1','executor-code-runtime-reconcile-v1','coherent-frozen-host-upgrade-v2','coherent-frozen-repair-v1','emergency-witness-image-v1') else 'normalCodeManifestSha256' if p['recoveryProtocol']=='v5-checkpoint' else 'newCodeManifestSha256']==sha0(manifest_raw),'v3-epoch-pins')
        g={'kind':{'v3':'root-recovered-genesis-v3','v4':'root-recovered-genesis-v4','v4-bootstrap':'root-recovery-bootstrap-genesis-v4','v4-cold-bootstrap':'root-recovery-bootstrap-genesis-v4-cold','v5-checkpoint':'root-healthy-checkpoint-genesis-v5','runtime-incident-v1':'root-runtime-incident-genesis-v1','executor-code-v1':'root-executor-code-genesis-v1','executor-code-runtime-reconcile-v1':'root-executor-code-runtime-reconcile-genesis-v1','coherent-frozen-host-upgrade-v2':'root-coherent-frozen-host-genesis-v2','coherent-frozen-repair-v1':'root-coherent-frozen-repair-genesis-v1','emergency-witness-image-v1':'root-emergency-witness-image-v1-genesis'}[p['recoveryProtocol']],'profileSha256':profile_sha,'rootReceiptSha256':parents['rootReceiptSha256'],'activationCompleteSha256':parents['activationCompleteSha256'],'parentRootReceiptSha256':r['parentRootReceiptSha256'],'current':parents['current'],'releaseAuthority':False}
        if p['recoveryProtocol']=='v4':g.update(normalLineageSha256=r['normalLineageSha256'],normalPriorReleaseReceiptSha256=r['normalPriorReleaseReceiptSha256'])
        if p['recoveryProtocol'] in ('v4-bootstrap','v4-cold-bootstrap'):g.update(independentCodeManifestSha256=r['independentCodeManifestSha256'])
        if p['recoveryProtocol']=='v4-cold-bootstrap':g.update(coldEvidenceSha256=r['coldEvidenceSha256'])
        if p['recoveryProtocol']=='v5-checkpoint':g.update(normalLineageSha256=r['normalLineageSha256'],ancestorEvidenceSha256=r['ancestorEvidenceSha256'])
        if p['recoveryProtocol']=='runtime-incident-v1':
            from runtime_incident_resume_guard_v1 import require_resumed
            require_resumed(base,p,verify,root_verify,independent_enrollment(),uid)
            g={'kind':'root-runtime-incident-genesis-v1','profileSha256':profile_sha,'rootReceiptSha256':parents['rootReceiptSha256'],'activationCompleteSha256':parents['activationCompleteSha256'],'previousProfileSha256':r['oldProfileSha256'],'previousRootReceiptSha256':r['parentRootReceiptSha256'],'current':parents['current'],'incidentEvidenceSha256':r['incidentEvidenceSha256'],'independentCodeManifestSha256':r['newIndependentCodeManifestSha256'],'releaseAuthority':False}
        if p['recoveryProtocol']=='executor-code-v1':
            from executor_code_resume_guard_v1 import require_resumed
            require_resumed(base,p,verify,root_verify,independent_enrollment(),uid)
            g={'kind':'root-executor-code-genesis-v1','profileSha256':profile_sha,'rootReceiptSha256':parents['rootReceiptSha256'],'activationCompleteSha256':parents['activationCompleteSha256'],'previousProfileSha256':r['oldProfileSha256'],'previousRootReceiptSha256':r['parentRootReceiptSha256'],'current':parents['current'],'independentCodeManifestSha256':r['newIndependentCodeManifestSha256'],'releaseAuthority':False}
        if p['recoveryProtocol']=='executor-code-runtime-reconcile-v1':
            from executor_code_runtime_resume_guard_v1 import require_resumed
            require_resumed(base,p,verify,root_verify,independent_enrollment(),uid)
            g={'kind':'root-executor-code-runtime-reconcile-genesis-v1','profileSha256':profile_sha,'rootReceiptSha256':parents['rootReceiptSha256'],'activationCompleteSha256':parents['activationCompleteSha256'],'previousProfileSha256':r['oldProfileSha256'],'previousRootReceiptSha256':r['parentRootReceiptSha256'],'current':parents['current'],'independentCodeManifestSha256':r['newIndependentCodeManifestSha256'],'runtimeFenceEvidenceSha256':r['runtimeFenceEvidenceSha256'],'releaseAuthority':False}
        if p['recoveryProtocol']=='emergency-witness-image-v1':
            from emergency_frozen_resume_guard_v1 import require_resumed
            require_resumed(base,p,verify,root_verify,independent_enrollment(),uid)
            g={'kind':'root-emergency-witness-image-v1-genesis','profileSha256':profile_sha,'rootReceiptSha256':parents['rootReceiptSha256'],'activationCompleteSha256':parents['activationCompleteSha256'],'previousProfileSha256':r['oldProfileSha256'],'previousRootReceiptSha256':r['parentRootReceiptSha256'],'current':parents['current'],'independentCodeManifestSha256':r['newIndependentCodeManifestSha256'],'frozenEvidenceSha256':r['frozenEvidenceSha256'],'imageReceiptSha256':r['imageReceiptSha256'],'releaseAuthority':False}
        if p['recoveryProtocol'] in ('coherent-frozen-host-upgrade-v2','coherent-frozen-repair-v1'):
            if p['recoveryProtocol']=='coherent-frozen-repair-v1':from coherent_frozen_repair_resume_guard_v1 import require_resumed
            else:from coherent_frozen_resume_guard_v2 import require_resumed
            require_resumed(base,p,verify,root_verify,independent_enrollment(),uid)
            g={'kind':'root-coherent-frozen-repair-genesis-v1' if p['recoveryProtocol']=='coherent-frozen-repair-v1' else 'root-coherent-frozen-host-genesis-v2','profileSha256':profile_sha,'rootReceiptSha256':parents['rootReceiptSha256'],'activationCompleteSha256':parents['activationCompleteSha256'],'previousProfileSha256':r['oldProfileSha256'],'previousRootReceiptSha256':r['parentRootReceiptSha256'],'current':parents['current'],'independentCodeManifestSha256':r['newIndependentCodeManifestSha256'],'frozenEvidenceSha256':r['frozenEvidenceSha256'],'failedReleaseSha256':r['failedReleaseSha256'],'releaseAuthority':False}
            if p['recoveryProtocol']=='coherent-frozen-repair-v1':g.update({k:r[k] for k in ('supersededTicket','supersededPreparedReceiptSha256','supersededStartApprovalSha256')})
        return g
    return activated_receipt(base,p,profile_sha,verify,root_verify,owner_uid=uid,code_manifest_sha=sha0(manifest_raw))

def main():
    require0(sys.flags.isolated and sys.dont_write_bytecode and len(sys.argv)==2 and sys.argv[1] in ('root','transport') and pathlib.Path(__file__).resolve()==CODE/'entry_v2.py')
    role=sys.argv[1]
    public=json0(read0(CONFIG/'transport-profile.json',0,0o444,8192))
    require0(set(public)=={'profileSha256','codeManifestSha256','protocol'} and public['protocol']=='odisseu-contabo-service-v2')
    require0(all(re.fullmatch('[a-f0-9]{64}',public[x]) for x in ('profileSha256','codeManifestSha256')))
    verify_code(public['codeManifestSha256']);sys.path.insert(0,str(CODE))
    from cryptography.hazmat.primitives.serialization import load_der_private_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    if role=='transport':
        require0(os.geteuid()!=0)
        from release_transport import read
        from transport_v2 import cycle
        cred=pathlib.Path(os.environ['CREDENTIALS_DIRECTORY'])
        key=load_der_private_key(read(cred/'transport-key',(0,os.getuid()),(0o400,0o440),256),None)
        token=read(cred/'site-token',(0,os.getuid()),(0o400,0o440),512).decode('ascii')
        require0(isinstance(key,Ed25519PrivateKey) and re.fullmatch('[A-Za-z0-9_-]{43}',token))
        print(cycle(key,token,public['profileSha256'],OUT,IN),flush=True);return
    require0(os.geteuid()==0)
    from plan_contract import decode,canonical,require,pinned_ed25519_verifier
    from node_successor_v2 import NodePolicy
    from lifecycle_v2 import LocalProfile
    from phase_journal import Journal
    from node_runtime_v2 import NodeRuntime,Evidence
    from root_service_v2 import RootCoordinator,Outbox
    import pwd,time,types
    profile_raw=read0(BASE/'profile.json',0,0o400,32768);require0(sha0(profile_raw)==public['profileSha256'])
    p=decode(profile_raw,32768)
    fields0={'protocol','capabilities','slots','fixtureSha256','evidenceSha256','priorLegacyReceiptSha256','siteSPKI','siteKeySha256','workflowSha256','builderTreeSha','hostProfileSha256'}
    recovered='priorRestoreEvidenceSha256' in p
    mode=p.get('recoveryProtocol');extra={'recoveryProtocol','parentRootReceiptSha256','parentActivationCompleteSha256'} if mode in ('v3','v4','v4-bootstrap','v4-cold-bootstrap','v5-checkpoint','runtime-incident-v1','executor-code-v1','executor-code-runtime-reconcile-v1','coherent-frozen-host-upgrade-v2','coherent-frozen-repair-v1','emergency-witness-image-v1') else set()
    if mode=='v4':extra|={'normalLineageSha256','normalPriorReleaseReceiptSha256','oldBaselineSeedSha256'}
    if mode in ('v4-bootstrap','v4-cold-bootstrap'):extra|={'bootstrapEvidenceSha256','independentCodeManifestSha256'}
    if mode=='v4-cold-bootstrap':extra|={'coldEvidenceSha256'}
    if mode=='v5-checkpoint':extra|={'normalLineageSha256','normalPriorReleaseReceiptSha256','oldBaselineSeedSha256','independentCodeManifestSha256','ancestorEvidenceSha256'}
    if mode in ('executor-code-v1','executor-code-runtime-reconcile-v1'):extra|={'independentCodeManifestSha256','normalLineageSha256','normalPriorReleaseReceiptSha256'}
    if mode=='executor-code-runtime-reconcile-v1':extra|={'runtimeFenceEvidenceSha256'}
    if mode in ('coherent-frozen-host-upgrade-v2','coherent-frozen-repair-v1','emergency-witness-image-v1'):extra|={'frozenEvidenceSha256','independentCodeManifestSha256'}
    if mode=='emergency-witness-image-v1':extra|={'imageReceiptSha256'}
    if mode=='runtime-incident-v1':extra|={'incidentEvidenceSha256','independentCodeManifestSha256','normalLineageSha256','normalPriorReleaseReceiptSha256'}
    require0(set(p)==fields0|({'priorRestoreEvidenceSha256'} if recovered else set())|extra and
        p['protocol']=='odisseu-contabo-local-node-service-v2' and p['capabilities']==['node'] and
        re.fullmatch('[a-f0-9]{40}',p['builderTreeSha']) and re.fullmatch('[a-f0-9]{64}',p['workflowSha256']))
    # Local evidence module is separately owner-enrolled after independent
    # source/native/provenance verification. Never provided by candidate ZIP.
    raw=read0(BASE/'admitted_host_v2.py',0,0o400);require0(sha0(raw)==p['evidenceSha256'])
    module=types.ModuleType('admitted_host_v2');module.__file__=str(BASE/'admitted_host_v2.py')
    exec(compile(raw,module.__file__,'exec'),module.__dict__)
    evidence=module.enroll(BASE,p)
    require0(type(evidence) is Evidence)
    fixture=read0(BASE/'fixture.cjs',0,0o400,128000)
    key=load_der_private_key(read0(BASE/'identity'/'root-signing.der',0,0o600,256),None)
    require0(isinstance(key,Ed25519PrivateKey))
    profile=LocalProfile(public['profileSha256'],frozenset(p['capabilities']))
    node_policy=NodePolicy(profile.sha256,p['slots'],p['fixtureSha256'])
    verify=pinned_ed25519_verifier(p['siteSPKI'],p['siteKeySha256'])
    baseline_key=load_der_private_key(read0(BASE/'identity'/'baseline-signing.der',0,0o600,256),None)
    require0(isinstance(baseline_key,Ed25519PrivateKey))
    # A recovered prior runtime has a distinct signed chain; never
    # authorize it by rewriting a previous successful legacy terminal.
    prior=p['priorLegacyReceiptSha256']
    from canonical_lineage_v2 import genesis
    genesis_fn=lambda:genesis(prior,profile.sha256)
    if recovered:
        from prior_restore_activation_v2 import activated_receipt
        from dataclasses import replace
        def root_verify(b,s):
            try:key.public_key().verify(s,b);return True
            except Exception:return False
        def recovered_genesis():
            from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
            import base64
            der=baseline_key.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
            return recovered_genesis_packet(BASE,p,profile.sha256,verify,root_verify,base64.b64encode(der).decode('ascii'),sha0(der),read0(CODE/'manifest.json',0,0o444,65536),lambda:decode(read0(pathlib.Path('/opt/odisseu-independent-recovery-v1/enrollment.json'),0,0o400,32768)))
        g=recovered_genesis()
        prior=g['rootReceiptSha256'];genesis_fn=lambda:g
        original=evidence
        def restored_prior(digest,state):
            current=recovered_genesis()
            return (current==g and digest==prior and state['identity']==g['current']
                and state['ready'] is True and state['writerOpen'] is True and state['sourceRetired'] is True)
        evidence=replace(original,verify_legacy_terminal=restored_prior)
    runtime=NodeRuntime(BASE,Journal(BASE/'journal'),profile,node_policy,fixture,evidence,verify,baseline_key=baseline_key)
    prepare_gate=None
    if recovered and (CODE/'healthy_checkpoint_v5.py').is_file():
        # New reviewed bootstrap code always requires independent plane.
        # Even a valid Site ticket cannot exceed locally verified bounds
        # or introduce a successor while independent profile is stale.
        def prepare_gate():
            from repeated_recovery_archive_v3 import parent_chain
            from normal_release_lineage_v4 import verify_chain
            from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
            import base64
            from plan_contract import require
            q=decode(read0(pathlib.Path('/opt/odisseu-independent-recovery-v1/enrollment.json'),0,0o400,32768))
            if q['protocol']!='odisseu-contabo-independent-recovery-enrollment-v1' or q['mode']!='full-recovery' or q['profileSha256']!=profile.sha256 or q['parentRootReceiptSha256']!=prior:return False
            der=baseline_key.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo);bp=base64.b64encode(der).decode('ascii');bpin=sha0(der)
            parents=parent_chain(BASE,BASE,verify,root_verify,full=False,baseline_public=bp,baseline_pin=bpin,installed_manifest=read0(CODE/'manifest.json',0,0o444,65536))
            require(parents['rootReceiptSha256']==prior,'checkpoint-gate-parent')
            with runtime.j.lock():
                if any(runtime.j.path.glob('healthy-checkpoint-*-intent.json')):return False
                lineage=verify_chain(BASE,runtime.j,profile.sha256,parents,bp,bpin)
            return len(lineage['edges'])<8 and parents['depth']<7
    transport_uid=pwd.getpwnam('odisseu-release-v2-transport').pw_uid;require0(transport_uid>0)
    clock=lambda:int(time.time())
    coordinator=RootCoordinator(runtime,IN,Outbox(OUT,key,clock),prior,clock=clock,transport_uid=transport_uid,genesis=genesis_fn,prepare_gate=prepare_gate)
    print(coordinator.cycle(),flush=True)
if __name__=='__main__':
    try:main()
    except Exception as e:print('V2_EXECUTOR_REFUSED',type(e).__name__,flush=True);raise SystemExit(2)
