"""Pinned code-only recovery install; no profile change or runtime authority.
A one-shot owner-reviewed local operation, not a remote-selected action.
"""
import base64,os,re
from pathlib import Path
from plan_contract import canonical,decode,require,fields,sha,matches,HEX40,HEX64,TICKET,VERSION
from preparation_bridge import directory,read_exact
from candidate_builder import exclusive,sync
def manifest(raw,code,uid):
    m=decode(raw,65536);directory(code,uid,0o755)
    require(fields(m,{'protocol','files'}) and m['protocol']=='odisseu-root-code-v2' and
      type(m['files']) is dict and bool(m['files']) and {p.name for p in code.iterdir()}==set(m['files'])|{'manifest.json'},'recovery-code-inventory')
    for name,digest in m['files'].items():
        require(re.fullmatch(r'[a-z][a-z0-9_]*\.py',name) and matches(HEX64,digest) and
            sha(read_exact(code/name,uid,0o444,1024*1024))==digest,'recovery-code-file')
    require(read_exact(code/'manifest.json',uid,0o444,65536)==raw,'recovery-code-manifest')
    return m

PROTOCOL='odisseu-contabo-recovery-code-v2'
FIELDS={'protocol','action','ticket','profileSha256','oldCodeManifestSha256','newCodeManifestSha256','reviewedSourceSha',
    'failureReceiptSha256','previousSourceSha','previousVersion','priorReleaseReceiptSha256','authoritySnapshotSha256',
    'approvedAt','expiresAt','releaseAuthority'}
ACTIVE='candidate-pipeline-active.json'
# Narrow code change only, no changes to pinned evidence, profile or unit files.
CHANGED={'candidate_pipeline_v2.py','root_service_v2.py','machine_v2.py','transport_v2.py','node_runtime_v2.py'}
ADDED={'candidate_abandon_v2.py','recovery_code_v2.py','recovery_host_v2.py'}

def approval(raw,verify,now):
    e=decode(raw,16384)
    require(fields(e,{'payload','signature'}) and type(e['signature']) is str and
        re.fullmatch(r'[A-Za-z0-9+/]{86}==',e['signature']),'recovery-code-envelope')
    payload=e['payload'].encode('ascii');sig=base64.b64decode(e['signature'],validate=True)
    require(len(sig)==64 and verify(PROTOCOL.encode()+b'\n'+payload,sig) is True,'recovery-code-signature')
    p=decode(payload,8192)
    require(fields(p,FIELDS) and p['protocol']==PROTOCOL and p['action']=='install' and p['releaseAuthority'] is False and
        matches(TICKET,p['ticket']) and all(matches(HEX64,p[k]) for k in p if k.endswith('Sha256')) and
        matches(HEX40,p['reviewedSourceSha']) and matches(HEX40,p['previousSourceSha']) and matches(VERSION,p['previousVersion']) and
        p['oldCodeManifestSha256']!=p['newCodeManifestSha256'] and type(now) is int and
        type(p['approvedAt']) is int and type(p['expiresAt']) is int and
        p['approvedAt']<=now<p['expiresAt']<=p['approvedAt']+1800,'recovery-code-approval')
    return p

def verify_source(p,old,new,api):
    from github_node_provenance_v2 import BASE,repository,BUILDER_PATH
    require(repository(api(BASE)),'recovery-code-repository')
    src=p['reviewedSourceSha'];commit=api(BASE+'/git/commits/'+src)
    require(commit.get('sha')==src,'recovery-code-reviewed-commit')
    o=old['files'];n=new['files']
    require(set(n)-set(o)==ADDED and set(o)<=set(n) and {k for k in o if o[k]!=n[k]}==CHANGED,
        'recovery-code-change-scope')
    for k in CHANGED|ADDED:
        path='/'.join(BUILDER_PATH)+'/'+k
        f=api(BASE+'/contents/'+path+'?ref='+src)
        require(f.get('path')==path and f.get('type')=='file' and f.get('encoding')=='base64','recovery-code-source-file')
        b=base64.b64decode(f['content'].replace('\n',''),validate=True)
        require(len(b)==f.get('size') and 0<len(b)<=1024*1024 and sha(b)==n[k],'recovery-code-source-hash')
    return True

def install(base,code,config,staged,journal,raw,verify,observe,verify_baseline,verify_idle,api,clock,*,uid=0):
    """Only executor code and its independently approved manifest change.
    Requires stopped V2 units, no new jobs, exact incumbent snapshot and
    failed active journal. Archive old code and transport config by rename;
    persist intent before any mutation, never automatically repair partial swap.
    Paths and trusted callbacks are locally supplied, not remotely selected."""
    base,code,config,staged=map(Path,(base,code,config,staged))
    with journal.lock() as j:
        p=approval(raw,verify,clock());profile=read_exact(base/'profile.json',uid,0o400,32768)
        require(sha(profile)==p['profileSha256'],'recovery-code-profile')
        q=decode(profile);require(q['priorLegacyReceiptSha256']==p['priorReleaseReceiptSha256'],'recovery-code-prior')
        oldraw=read_exact(code/'manifest.json',uid,0o444,65536);newraw=read_exact(staged/'manifest.json',uid,0o444,65536)
        require((sha(oldraw),sha(newraw))==(p['oldCodeManifestSha256'],p['newCodeManifestSha256']),'recovery-code-manifests')
        old=manifest(oldraw,code,uid);new=manifest(newraw,staged,uid)
        require(verify_source(p,old,new,api),'recovery-code-provenance')
        oldtransport=read_exact(config/'transport-profile.json',uid,0o444,8192)
        expected={'protocol':'odisseu-contabo-service-v2','profileSha256':p['profileSha256'],'codeManifestSha256':p['oldCodeManifestSha256']}
        require(decode(oldtransport)==expected,'recovery-code-config')
        s=j._checked(ACTIVE)
        require(s['stage']=='failed-preserved' and s['releaseAuthority'] is False and 'proofsSha256' not in s and
            'proofTicket' in s and sha(canonical(s))==p['failureReceiptSha256'] and
            (s['current']['revision'],s['current']['version'])==(p['previousSourceSha'],p['previousVersion']) and
            s['profileSha256']==p['profileSha256'] and not os.path.lexists(j.path/'active.json') and
            not any(re.fullmatch(r'[a-f0-9]{48}(?:-complete)?\.json',f.name) for f in j.path.iterdir()),
            'recovery-code-failed-state')
        from candidate_abandon_v2 import verify_image_only
        verify_image_only(base,s['sourceSha'],uid)
        expected_snapshot=observe()
        require(sha(canonical(expected_snapshot))==p['authoritySnapshotSha256'] and expected_snapshot['identity']==s['current'] and
            verify_baseline(p,s,expected_snapshot) is True and verify_idle() is True,'recovery-code-incumbent')
        d=base/'recovery-code';require(not os.path.lexists(d),'recovery-code-attempt-preserved')
        require(code.parent==staged.parent and code.stat().st_dev==staged.stat().st_dev==base.stat().st_dev and
            config.stat().st_dev==base.stat().st_dev,'recovery-code-filesystem')
        claimed=clock();require(p['approvedAt']<=claimed<p['expiresAt'],'recovery-code-expired')
        d.mkdir(mode=0o700);sync(d.parent)
        intent={'approval':p,'approvalEnvelope':raw.decode('ascii'),'approvalSha256':sha(raw),'claimedAt':claimed,
            'snapshot':expected_snapshot,'failed':s,'releaseAuthority':False}
        exclusive(d/'intent.json',canonical(intent));sync(d)
        require(observe()==expected_snapshot and verify_idle() is True and j._checked(ACTIVE)==s,'recovery-code-pre-swap')
        os.rename(code,d/'old-code');sync(code.parent);sync(d)
        os.rename(staged,code);sync(code.parent);manifest(newraw,code,uid)
        os.rename(config/'transport-profile.json',d/'old-transport-profile.json');sync(config);sync(d)
        exclusive(config/'transport-profile.json',canonical({**expected,'codeManifestSha256':p['newCodeManifestSha256']}),0o444);sync(config)
        require(read_exact(base/'profile.json',uid,0o400,32768)==profile and
            j._checked(ACTIVE)==s and observe()==expected_snapshot and verify_baseline(p,s,expected_snapshot) is True and
            verify_idle() is True,'recovery-code-post-swap')
        result={'status':'RECOVERY_CODE_INSTALLED_NO_RELEASE','intentSha256':sha(canonical(intent)),
            'profileSha256':p['profileSha256'],'newCodeManifestSha256':p['newCodeManifestSha256'],'releaseAuthority':False}
        exclusive(d/'completed.json',canonical(result));sync(d);return result

def installed_pin(base,verify,profile_sha,new_manifest_sha,*,uid=0):
    """Revalidate immutable approval against actual installed manifest. The
    expiry controls original install claim, not future read-only validation."""
    d=Path(base)/'recovery-code';directory(d,uid,0o700)
    i=decode(read_exact(d/'intent.json',uid,0o400,65536),65536)
    r=decode(read_exact(d/'completed.json',uid,0o400,65536),65536)
    raw=i['approvalEnvelope'].encode('ascii');p=approval(raw,verify,i['claimedAt'])
    require(i['approval']==p and i['approvalSha256']==sha(raw) and sha(canonical(i['snapshot']))==p['authoritySnapshotSha256'] and
        sha(canonical(i['failed']))==p['failureReceiptSha256'] and
        r=={'status':'RECOVERY_CODE_INSTALLED_NO_RELEASE','intentSha256':sha(canonical(i)),
            'profileSha256':profile_sha,'newCodeManifestSha256':new_manifest_sha,'releaseAuthority':False} and
        (p['profileSha256'],p['newCodeManifestSha256'])==(profile_sha,new_manifest_sha),'recovery-code-installed-pin')
    return i
