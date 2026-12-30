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
def main():
    need(sys.flags.isolated and sys.dont_write_bytecode and len(sys.argv)==2 and sys.argv[1] in ('root','transport') and pathlib.Path(__file__).resolve()==CODE/'independent_recovery_entry_v1.py')
    public=decode0(read0(CONFIG/'transport-profile.json',0,0o444,8192))
    need(set(public)=={'protocol','profileSha256','codeManifestSha256'} and public['protocol']=='odisseu-contabo-independent-recovery-service-v1' and all(re.fullmatch('[a-f0-9]{64}',public[k]) for k in ('profileSha256','codeManifestSha256')))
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
        need(isinstance(key,Ed25519PrivateKey));print(cycle(key,token,public['profileSha256'],public['codeManifestSha256'],OUT,IN,clock=clock),flush=True);return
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
    require(set(p)=={'protocol','profileSha256','codeManifestSha256','parentRootReceiptSha256','normalCodeManifestSha256','normalRootSPKI','normalRootPin','siteSPKI','sitePin'} and p['protocol']=='odisseu-contabo-independent-recovery-enrollment-v1' and p['profileSha256']==public['profileSha256'] and p['codeManifestSha256']==public['codeManifestSha256'],'independent-root-enrollment')
    normal=read0(NORMAL/'profile.json',0,0o400,32768);np=decode(normal)
    nm=read0(NORMAL_CODE/'manifest.json',0,0o444,65536)
    require(sha(normal)==p['profileSha256'] and sha(nm)==p['normalCodeManifestSha256'],'independent-normal-profile')
    manifest(nm,NORMAL_CODE,0)
    normal_site=pinned_ed25519_verifier(np['siteSPKI'],np['siteKeySha256'])
    normal_root=pinned_ed25519_verifier(p['normalRootSPKI'],p['normalRootPin'])
    parent=parent_chain(NORMAL,NORMAL,normal_site,normal_root,full=False,installed_manifest=nm)
    require(parent['profileSha256']==p['profileSha256'] and parent['rootReceiptSha256']==p['parentRootReceiptSha256'],'independent-normal-parent')
    config=read0(NORMAL/'host-profile.json',0,0o400);require(sha(config)==np['hostProfileSha256'],'independent-host-profile')
    mod=module_from(NORMAL/'admitted_host_v2.py',np['evidenceSha256'],'independent_recovery_host');host=mod.Host(NORMAL,np,decode(config));host.check_code()
    site=pinned_ed25519_verifier(p['siteSPKI'],p['sitePin'])
    key=load_der_private_key(read0(BASE/'identity'/'root-signing.der',0,0o600,256),None);require(isinstance(key,Ed25519PrivateKey),'independent-root-key')
    def verify_root(b,s):
        try:key.public_key().verify(s,b);return True
        except Exception:return False
    enrollment=Enrollment(p['profileSha256'],p['parentRootReceiptSha256'],p['codeManifestSha256'])
    uid=pwd.getpwnam('odisseu-recovery-v1-transport').pw_uid;require(uid>0,'independent-transport-uid')
    print(cycle(Journal(BASE/'journal'),Journal(NORMAL/'journal'),enrollment,site,key,verify_root,lambda q,f,c:observe(host,q,f,c),IN,OUT,transport_uid=uid,clock=clock),flush=True)
if __name__=='__main__':
    try:main()
    except Exception as exc:print('INDEPENDENT_RECOVERY_REFUSED_PRESERVED',type(exc).__name__,flush=True);raise SystemExit(2)
