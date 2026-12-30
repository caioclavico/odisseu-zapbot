"""One-time isolated entry point for a reviewed inert profile migration bundle.

Its own hash must be independently checked before execution (like the legacy
entrypoint). It verifies every adjacent setup file and installed public code
manifest before loading any adapter. No installation and no service changes.
"""
import argparse,hashlib,json,os,pathlib,re,stat,sys

FILES={'profile_transition_entry_v2.py','profile_transition_v2.py',
       'profile_transition_host_v2.py','profile_transition_relay_v2.py'}
BUNDLE=pathlib.Path('/opt/odisseu-contabo-profile-transition-v2')
CODE=pathlib.Path('/opt/odisseu-contabo-release-code-v2')
CONFIG=pathlib.Path('/etc/odisseu-contabo-release-v2')

def need(x):
    if not x:raise ValueError('profile-entry-refused')
def digest(b):return hashlib.sha256(b).hexdigest()
def read0(p,mode=0o444,limit=1024*1024,owner=0):
    need(p.resolve()==p)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_uid==owner and
          s.st_nlink==1 and stat.S_IMODE(s.st_mode)==mode and 0<s.st_size<=limit)
        b=f.read(limit+1);need(len(b)==s.st_size);return b
def canonical0(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def decode0(b):
    x=json.loads(b);need(canonical0(x)==b);return x
def verify_dir(p,owner=0):
    s=p.lstat();need(p.resolve()==p and stat.S_ISDIR(s.st_mode) and s.st_uid==owner and stat.S_IMODE(s.st_mode)==0o755)
def verify_bundle(path,pin,owner=0):
    verify_dir(path,owner);raw=read0(path/'manifest.json',limit=65536,owner=owner);need(digest(raw)==pin)
    m=decode0(raw)
    need(set(m)=={'protocol','files'} and m['protocol']=='odisseu-contabo-profile-transition-bundle-v2' and set(m['files'])==FILES)
    need({p.name for p in path.iterdir()}==FILES|{'manifest.json'})
    for n,h in m['files'].items():need(re.fullmatch('[a-f0-9]{64}',h) and digest(read0(path/n,owner=owner))==h)
def verify_installed(code,config,owner=0):
    verify_dir(code,owner);verify_dir(config,owner)
    p=decode0(read0(config/'transport-profile.json',limit=8192,owner=owner))
    need(set(p)=={'protocol','profileSha256','codeManifestSha256'} and p['protocol']=='odisseu-contabo-service-v2')
    raw=read0(code/'manifest.json',limit=65536,owner=owner);need(digest(raw)==p['codeManifestSha256'])
    m=decode0(raw)
    need(set(m)=={'protocol','files'} and m['protocol']=='odisseu-root-code-v2' and
      type(m['files']) is dict and set(m['files'])=={x.name for x in code.glob('*.py')} and
      {x.name for x in code.iterdir()}==set(m['files'])|{'manifest.json'})
    for n,h in m['files'].items():need(re.fullmatch('[a-z][a-z0-9_]*\\.py',n) and re.fullmatch('[a-f0-9]{64}',h) and digest(read0(code/n,owner=owner))==h)
def main():
    p=argparse.ArgumentParser();p.add_argument('--bundle-sha256',required=True);p.add_argument('--role',choices=('host','relay'),required=True)
    a,rest=p.parse_known_args()
    need(sys.flags.isolated and sys.dont_write_bytecode and pathlib.Path(__file__).resolve()==BUNDLE/'profile_transition_entry_v2.py')
    need((a.role=='host')==(os.geteuid()==0))
    verify_bundle(BUNDLE,a.bundle_sha256);verify_installed(CODE,CONFIG)
    sys.path.insert(0,str(CODE));sys.path.insert(0,str(BUNDLE))
    sys.argv=[sys.argv[0]]+rest
    if a.role=='host':
        from profile_transition_host_v2 import main as run
    else:
        from profile_transition_relay_v2 import main as run
    run()
if __name__=='__main__':
    try:main()
    except Exception as e:print('PROFILE_TRANSITION_ENTRY_REFUSED',type(e).__name__,flush=True);raise SystemExit(2)
