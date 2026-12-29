"""Explicit one-time activation of an independently captured V2 executor.

Do not run before separate owner approval of exact enrollment receipt, public
baseline, Site profile and independent GitHub read-only credential. Stops
only V1 executor timers, never the production controller or bot. Preserves
intent on failure. This script is NOT executed by repository tests/CI.
"""
from pathlib import Path
import os,stat,shutil,subprocess,time,re
from plan_contract import canonical,decode,require,sha,matches,HEX64
from preparation_bridge import directory,read_exact
from candidate_builder import exclusive,sync
from stage_service_v2 import CODE,UNITS
from admitted_host_v2 import enroll
from enroll_host_v2 import find_legacy_terminal
from canonical_lineage_v2 import lineage
from entry_v2 import CODE as DEST_CODE,BASE as DEST_BASE,CONFIG as DEST_CONFIG
LEGACY=Path('/opt/odisseu-contabo-sealed-release-v1/identity')
OLD_TIMERS=('odisseu-release-root.timer','odisseu-release-transport.timer')
OLD_SERVICES=('odisseu-release-root.service','odisseu-release-transport.service')
NEW_TIMERS=('odisseu-release-v2-root.timer','odisseu-release-v2-transport.timer')
CONTROLLER='odisseu-contabo-host-controller-v1.service'

def run(*args,timeout=90):
    return subprocess.check_output(['/usr/bin/systemctl',*args],stderr=subprocess.DEVNULL,timeout=timeout)
def state(unit):return run('show',unit,'-p','ActiveState','--value').strip()
def controller_id():return run('show',CONTROLLER,'-p','ActiveState','-p','MainPID','-p','ExecStart','-p','Result')
def legacy_unit(unit):
    require(unit in (*OLD_SERVICES,*OLD_TIMERS),'v2-install-legacy-unit')
    fields=('ActiveState','SubState') if unit in OLD_TIMERS else ('ActiveState','SubState','MainPID','Result','ExecMainStatus')
    args=[v for k in fields for v in ('-p',k)]
    data=dict(row.split('=',1) for row in run('show',unit,*args).decode('ascii').splitlines())
    require(set(data)==set(fields),'v2-install-legacy-unit-properties')
    return data

def legacy_idle(expected,*,show=legacy_unit,verify=lineage):
    # A failed zero-PID legacy root is only the exact observed, completed
    # canonical bootstrap retirement. Never reset failed units or reinterpret
    # arbitrary service errors as idle. The lineage validator proves BOTH
    # journals have no active or orphan ticket and all terminal receipts agree.
    terminal,_,wrapper=verify(expected)
    root,transport=(show(n) for n in OLD_SERVICES)
    dead=lambda d:d['ActiveState']=='inactive' and d['SubState']=='dead' and d['MainPID']=='0'
    failed=root=={'ActiveState':'failed','SubState':'failed','MainPID':'0','Result':'exit-code','ExecMainStatus':'2'}
    require(dead(root) or (failed and wrapper is not None and terminal['version']=='v0.24.5' and
        wrapper['terminalReceiptSha256']==expected and wrapper['status']=='LOCAL_OWNER_AUTHORIZED_CANONICAL_RELEASE_COMPLETED'),
        'v2-install-legacy-root-not-exact-idle')
    require(dead(transport),'v2-install-legacy-transport-not-idle')
    for n in OLD_TIMERS:
        t=show(n)
        require(t['ActiveState']=='inactive' and t['SubState']=='dead','v2-install-legacy-timer-not-idle')
    return True

def private_copy(src,dst,mode,limit=4096):
    # Local credential transfer between fixed root-only directories. No
    # value ever becomes argv, stdout, repository artifact or Site payload.
    raw=read_exact(src,0,mode,limit);exclusive(dst,raw,mode)
def install(prepared,digest,github_token_path):
    require(os.geteuid()==0 and matches(HEX64,digest),'v2-install-approval')
    prepared=Path(prepared);directory(prepared,0,0o700)
    receipt_raw=read_exact(prepared/'enrollment-receipt.json',0,0o400,32768);r=decode(receipt_raw)
    require(sha(receipt_raw)==digest and r['status']=='CONCRETE_HOST_ENROLLMENT_CAPTURED_INERT_NO_RELEASE' and
        r['serviceInstalled'] is False and r['releaseAuthority'] is False,'v2-install-receipt')
    if 'observationWindowSha256' in r:
        from observation_window_v2 import verify_window_receipt
        require(verify_window_receipt(prepared/'observation-window',r['observationWindowSha256'],r['nativeReceiptSha256']),
            'v2-install-observation-window')
    else:
        require(not os.path.lexists(prepared/'observation-window'),'v2-install-unbound-observation-window')
    require(not any(os.path.lexists(p) for p in (DEST_CODE,DEST_BASE,DEST_CONFIG)) and
        not (prepared/'activation.intent').exists(),'v2-install-already-attempted')
    profile_raw=read_exact(prepared/'profile.json',0,0o400,32768);profile=decode(profile_raw)
    require(sha(profile_raw)==r['profileSha256'],'v2-install-profile')
    find_legacy_terminal(r['legacyReceiptSha256'])
    # All pinned actual host evidence rechecked before executor switch.
    adapter=read_exact(prepared/'admitted_host_v2.py',0,0o400,1024*1024)
    require(sha(adapter)==profile['evidenceSha256'],'v2-install-host-adapter')
    evidence=enroll(prepared,profile);live=evidence.heartbeat()
    require(evidence.verify_legacy_terminal(r['legacyReceiptSha256'],live) is True,'v2-install-legacy-live')
    before=controller_id();require(state(CONTROLLER)==b'active','v2-install-controller')
    manifest_raw=read_exact(prepared/'service'/'code'/'manifest.json',0,0o444,65536);manifest=decode(manifest_raw,65536)
    transport_raw=read_exact(prepared/'transport-profile.json',0,0o444,8192);transport=decode(transport_raw,8192)
    require(sha(manifest_raw)==transport['codeManifestSha256'] and transport['profileSha256']==r['profileSha256'] and set(manifest['files'])==set(CODE),'v2-install-manifest')
    for n in CODE:require(sha(read_exact(prepared/'service'/'code'/n,0,0o444,1024*1024))==manifest['files'][n],'v2-install-code-pin')
    service=decode(read_exact(prepared/'service'/'receipt.json',0,0o400,32768))
    for n in UNITS:
        require(sha(read_exact(prepared/'service'/'units'/n,0,0o444,65536))==service['units'][n] and not Path('/etc/systemd/system',n).exists(),'v2-install-unit-pin')
    # One-time independently scoped GitHub credential is supplied by owner
    # directly as an existing root-local 0400 file, never through chat/Site.
    token=Path(github_token_path);raw=read_exact(token,0,0o400,512);require(raw.isascii() and 20<=len(raw.strip())<=512,'v2-install-github-token')
    from github_node_provenance_v2 import github_api,BASE as GITHUB_BASE,repository
    api=github_api(raw.decode('ascii').strip());require(repository(api(GITHUB_BASE)),'v2-install-github-repo')
    require(type(api(GITHUB_BASE+'/actions/workflows?per_page=10').get('workflows')) is list,'v2-install-github-actions')
    del raw,api
    # Verify the exact legacy retirement before recording any activation
    # intent or touching timers. In particular a historical failed unit with
    # no process is not a reason to repeatedly reset or rerun the old executor.
    require(legacy_idle(r['legacyReceiptSha256']) and controller_id()==before,'v2-install-controller-drift')
    exclusive(prepared/'activation.intent',canonical({'enrollmentReceiptSha256':digest,'controllerPreserved':True,'releaseAuthority':False}));sync(prepared)
    # Disable only already-idle legacy timers; verify exact idle again.
    run('disable','--now',*OLD_TIMERS)
    require(legacy_idle(r['legacyReceiptSha256']) and controller_id()==before,'v2-install-controller-drift')
    for p,m in ((DEST_CODE,0o755),(DEST_BASE,0o700),(DEST_CONFIG,0o755)):p.mkdir(mode=m);sync(p.parent)
    for name in CODE+('manifest.json',):
        exclusive(DEST_CODE/name,read_exact(prepared/'service'/'code'/name,0,0o444,1024*1024),0o444)
    for name in ('profile.json','host-profile.json','fixture.cjs','admitted_host_v2.py','public-baseline.json'):
        exclusive(DEST_BASE/name,read_exact(prepared/name,0,0o400,1024*1024))
    for name in ('templates','native-code','native-observations'):
        shutil.copytree(prepared/name,DEST_BASE/name)
    for name in ('journal','candidates','transactions','plans','terminal','baseline-rotations'):(DEST_BASE/name).mkdir(mode=0o700)
    if (prepared/'native-cache.json').exists():exclusive(DEST_BASE/'native-cache.json',read_exact(prepared/'native-cache.json',0,0o400,4096))
    (DEST_BASE/'identity').mkdir(mode=0o700)
    private_copy(prepared/'identity'/'baseline-signing.der',DEST_BASE/'identity'/'baseline-signing.der',0o600)
    for name,mode in (('root-signing.der',0o600),('transport-signing.der',0o600),('site-token',0o600)):
        private_copy(LEGACY/name,DEST_BASE/'identity'/name,mode)
    private_copy(token,DEST_BASE/'identity'/'github-read-token',0o400,512)
    exclusive(DEST_CONFIG/'transport-profile.json',transport_raw,0o444)
    # System account carries only transport role, no Docker/sudo groups.
    import pwd
    try:pwd.getpwnam('odisseu-release-v2-transport');raise ValueError('v2-install-existing-transport-user')
    except KeyError:pass
    subprocess.run(['/usr/sbin/useradd','--system','--user-group','--no-create-home','--shell','/usr/sbin/nologin','odisseu-release-v2-transport'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for n in UNITS:exclusive(Path('/etc/systemd/system',n),read_exact(prepared/'service'/'units'/n,0,0o444,65536),0o644)
    for p in (DEST_CODE,DEST_BASE,DEST_CONFIG,DEST_BASE/'identity',Path('/etc/systemd/system')):sync(p)
    require(controller_id()==before,'v2-install-prestart-controller')
    run('daemon-reload');run('enable','--now',*NEW_TIMERS)
    require(all(state(n)==b'active' for n in NEW_TIMERS) and controller_id()==before,'v2-install-timer-or-controller')
    result={'status':'V2_EXECUTOR_TIMERS_INSTALLED_NO_BOT_RESTART_NO_RELEASE','profileSha256':r['profileSha256'],'enrollmentReceiptSha256':digest,'releaseAuthority':False}
    exclusive(prepared/'activation.complete',canonical(result));sync(prepared);return result
if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--activate-executor-only',required=True,action='store_true')
    p.add_argument('--prepared',required=True);p.add_argument('--approved-receipt-sha256',required=True);p.add_argument('--github-token-file',required=True)
    a=p.parse_args()
    try:print(canonical(install(a.prepared,a.approved_receipt_sha256,a.github_token_file)).decode(),flush=True)
    except Exception as exc:
        reason=str(exc) if re.fullmatch('[a-z0-9-]{1,96}',str(exc)) else type(exc).__name__
        print('V2_EXECUTOR_INSTALL_REFUSED_PRESERVED',reason,flush=True);raise SystemExit(2)
