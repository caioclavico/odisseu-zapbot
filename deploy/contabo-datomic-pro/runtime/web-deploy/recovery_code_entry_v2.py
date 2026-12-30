#!/usr/bin/python3
"""Owner-invoked one-shot recovery-code staging/installation.
Run only from hash-verified reviewed local package with python3 -I -B.
Never starts/stops units or bot automatically. No remote selected executable.
"""
import argparse,os,pathlib,sys,types,time,base64
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from plan_contract import require,canonical,decode,sha,matches,HEX40
from preparation_bridge import read_exact,directory
from candidate_builder import exclusive,sync
from recovery_code_v2 import manifest,verify_source,install,approval,ADDED,CHANGED,ACTIVE
from recovery_host_v2 import snapshot
from candidate_abandon_v2 import verify_image_only
from phase_journal import Journal
from github_node_provenance_v2 import BASE as GH_BASE,BUILDER_PATH
from github_node_pack_v2 import verify_enrollment
from node_successor_v2 import NodeDocker

BASE=pathlib.Path('/opt/odisseu-contabo-sealed-release-v2')
CODE=pathlib.Path('/opt/odisseu-contabo-release-code-v2')
CONFIG=pathlib.Path('/etc/odisseu-contabo-release-v2')
TIMERS=('odisseu-release-v2-root.timer','odisseu-release-v2-transport.timer')
SERVICES=('odisseu-release-v2-root.service','odisseu-release-v2-transport.service')

def host():
    raw=read_exact(BASE/'profile.json',0,0o400,32768);p=decode(raw)
    mraw=read_exact(CODE/'manifest.json',0,0o444,65536)
    old=manifest(mraw,CODE,0)
    # The helper package is independently hash-reviewed. Additionally refuse
    # if its unchanged dependency bytes diverge from the installed manifest.
    package=pathlib.Path(__file__).resolve().parent
    for name,digest in old['files'].items():
        if name in CHANGED:continue
        local=package/name
        require(local.is_file() and local.resolve()==local and sha(local.read_bytes())==digest,'recovery-entry-unchanged-dependency')
    conf=decode(read_exact(CONFIG/'transport-profile.json',0,0o444,8192))
    require(conf=={'protocol':'odisseu-contabo-service-v2','profileSha256':sha(raw),'codeManifestSha256':sha(mraw)},'recovery-entry-manifest')
    ev=read_exact(BASE/'admitted_host_v2.py',0,0o400,1024*1024);cfg=read_exact(BASE/'host-profile.json',0,0o400,32768)
    require(sha(ev)==p['evidenceSha256'] and sha(cfg)==p['hostProfileSha256'],'recovery-entry-evidence')
    m=types.ModuleType('admitted_host_v2');m.__file__=str(BASE/'admitted_host_v2.py')
    exec(compile(ev,m.__file__,'exec'),m.__dict__)
    return raw,p,mraw,m.Host(BASE,p,decode(cfg))

def baseline(h,profile):
    from cryptography.hazmat.primitives.serialization import load_der_private_key,Encoding,PublicFormat
    k=load_der_private_key(read_exact(BASE/'identity'/'baseline-signing.der',0,0o600,256),None)
    der=k.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
    b,policy=verify_enrollment(read_exact(BASE/'public-baseline.json',0,0o400,32768),base64.b64encode(der).decode('ascii'),sha(der))
    require(policy.profile_sha==profile,'recovery-entry-baseline-profile')
    def verify(p,s,snap):
        l=h.live_light(h.context())
        return (s['current']==snap['identity']==l['identity'] and
                h.legacy_terminal(p['priorReleaseReceiptSha256'],l) is True and
                (b['previousSourceSha'],b['previousVersion'])==(p['previousSourceSha'],p['previousVersion']) and
                {name:sha(NodeDocker().read_slot(snap['holders']['node']['id'],name,policy)) for name in policy.slots}==b['baselineFileHashes'])
    return verify

def idle(h):
    for u in TIMERS+SERVICES:
        t=h.call(['/usr/bin/systemctl','show',u,'-p','ActiveState','-p','SubState','-p','MainPID']).decode('ascii')
        f=dict(x.split('=',1) for x in t.splitlines())
        if u in TIMERS:
            if f.get('ActiveState')!='inactive' or f.get('SubState')!='dead':return False
        elif not (f.get('MainPID')=='0' and (f.get('ActiveState'),f.get('SubState')) in {('inactive','dead'),('failed','failed')}):return False
    return True

def stage_code(h,oldraw,source):
    require(matches(HEX40,source),'recovery-entry-source')
    old=decode(oldraw,65536);files={}
    api=h.github()
    for n in CHANGED|ADDED:
        path='/'.join(BUILDER_PATH)+'/'+n
        f=api(GH_BASE+'/contents/'+path+'?ref='+source)
        require(f.get('path')==path and f.get('type')=='file' and f.get('encoding')=='base64','recovery-entry-reviewed-file')
        raw=base64.b64decode(f['content'].replace('\n',''),validate=True)
        require(len(raw)==f.get('size') and 0<len(raw)<=1024*1024,'recovery-entry-reviewed-size')
        files[n]=raw
    new={'protocol':old['protocol'],'files':{**old['files'],**{n:sha(raw) for n,raw in files.items()}}}
    require(verify_source({'reviewedSourceSha':source},old,new,api),'recovery-entry-provenance')
    d=CODE.with_name(CODE.name+'-recovery-'+source)
    if d.exists():
        require(manifest(canonical(new),d,0)==new,'recovery-entry-stage-drift')
    else:
        d.mkdir(mode=0o755);os.chmod(d,0o755)
        for n in new['files']:
            raw=files[n] if n in files else read_exact(CODE/n,0,0o444,1024*1024)
            require(sha(raw)==new['files'][n],'recovery-entry-stage-pin')
            exclusive(d/n,raw,0o444)
        exclusive(d/'manifest.json',canonical(new),0o444);sync(d);sync(d.parent)
        manifest(canonical(new),d,0)
    return d,canonical(new)

def main():
    require(os.geteuid()==0 and sys.flags.isolated and sys.dont_write_bytecode,'recovery-entry-root')
    a=argparse.ArgumentParser()
    a.add_argument('action',choices=('plan','install'));a.add_argument('reviewedSourceSha')
    a.add_argument('--approval-file');opts=a.parse_args()
    raw,p,old,h=host();profile=sha(raw);j=Journal(BASE/'journal')
    d,new=stage_code(h,old,opts.reviewedSourceSha)
    pin=lambda:snapshot(h,profile)
    verify=baseline(h,profile)
    if opts.action=='plan':
        # Read-only incumbent probe and inert stage, no authority.
        with j.lock():
            s=j._checked(ACTIVE);require(s['stage']=='failed-preserved' and 'proofTicket' in s and 'proofsSha256' not in s,'recovery-entry-failed')
            verify_image_only(BASE,s['sourceSha'],0)
            snap=pin()
            r={'profileSha256':profile,'oldCodeManifestSha256':sha(old),'newCodeManifestSha256':sha(new),
                'reviewedSourceSha':opts.reviewedSourceSha,'failureReceiptSha256':sha(canonical(s)),
                'previousSourceSha':s['current']['revision'],'previousVersion':s['current']['version'],
                'priorReleaseReceiptSha256':p['priorLegacyReceiptSha256'],'authoritySnapshotSha256':sha(canonical(snap)),
                'releaseAuthority':False}
            require(verify(r,s,snap) is True,'recovery-entry-baseline')
        print(canonical(r).decode('ascii'));return
    require(opts.approval_file is not None,'recovery-entry-approval')
    from plan_contract import pinned_ed25519_verifier
    verify_site=pinned_ed25519_verifier(p['siteSPKI'],p['siteKeySha256'])
    b=read_exact(pathlib.Path(opts.approval_file),0,0o400,16384)
    q=approval(b,verify_site,int(time.time()))
    require(q['reviewedSourceSha']==opts.reviewedSourceSha,'recovery-entry-approval-source')
    result=install(BASE,CODE,CONFIG,d,j,b,verify_site,pin,verify,lambda:idle(h),h.github(),lambda:int(time.time()))
    print(canonical(result).decode('ascii'))
if __name__=='__main__':
    try:main()
    except Exception as e:print('RECOVERY_CODE_REFUSED_PRESERVED',type(e).__name__,flush=True);raise SystemExit(2)
