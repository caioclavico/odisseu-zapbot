"""Build two exact PUBLIC source commits; boot actual app HTTP-only, no WA.
Dedicated GitHub CI only. No production registry/image/session/credentials.
"""
import json,os,pathlib,subprocess,tempfile,time,tarfile,hashlib,re,secrets
from contract import require
D=['docker','--host','unix:///var/run/docker.sock']
SOURCES=[
 ('56405f9ac4cc6f978f114e74b7c83ef4785b8859','4afd9eb3bb0ced8e72851efcc4f73d2c3ad1675b','0.24.5'),
 ('e444b9dcf67d02deab16387afcf1995391c7cb90','a4a3927587a17092d43b7da5e11e130cb8f96690','0.24.6')]
def call(*a,check=True,timeout=60):
 return subprocess.run(D+list(a),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,check=check)
def git(*a):
 return subprocess.check_output(['git',*a],timeout=90,stderr=subprocess.DEVNULL)
def inspect(kind,name):
 r=call(kind,'inspect',name,check=False)
 return json.loads(r.stdout)[0] if r.returncode==0 else None
def smoke():
 require(os.getenv('CI')=='true' and os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('ODISSEU_IMAGE_LAB_ONLY')=='1','actual-smoke-ci-only')
 label='odisseu.actual-offline-smoke';ident=secrets.token_hex(8);images=[]
 guard=pathlib.Path(__file__).with_name('no_whatsapp_guard.cjs').resolve()
 for source,tree,version in SOURCES:
  tag='odisseu-actual-offline-smoke:'+ident+'-'+version;name='odisseu-actual-offline-smoke-'+ident+'-'+version
  try:
   require(git('rev-parse',source+'^{tree}').decode().strip()==tree and json.loads(git('show',source+':package.json'))['version']==version,'actual-smoke-source')
   with tempfile.TemporaryDirectory(prefix='odisseu-public-source-') as t:
    context=pathlib.Path(t)/'source';context.mkdir()
    # Only tracked public source bytes, no user local files or credentials.
    archive=pathlib.Path(t)/'source.tar'
    with archive.open('xb') as f:subprocess.run(['git','archive','--format=tar',source],stdout=f,check=True,timeout=90)
    with tarfile.open(archive) as z:z.extractall(context,filter='data')
    log=pathlib.Path(t)/'build.log'
    with log.open('xb') as f:r=subprocess.run(D+['build','--pull','--label',label+'='+ident,'--label','odisseu.public-source='+source,'-t',tag,str(context)],stdout=f,stderr=subprocess.STDOUT,timeout=1500)
    if r.returncode:
     # Never print arbitrary build log: bounded known categories.
     raw=log.read_bytes()[-262144:].lower()
     print('ACTUAL_PUBLIC_IMAGE_BUILD_REFUSED',version,{'npm':b'npm' in raw,'dependency':b'dependenc' in raw,'network':b'timeout' in raw or b'network' in raw,'notFound':b'not found' in raw,'compiler':b'compile' in raw},flush=True);raise ValueError('actual-public-build-refused')
   im=inspect('image',tag);require(im['Config']['Labels'][label]==ident and im['Config']['Labels']['odisseu.public-source']==source,'actual-image-source-label');images.append(im['Id'])
   # Exactly one container in this smoke at a time. No session mount and
   # network=none; scratch data only, no real credentials or published ports.
   call('run','-d','--pull','never','--name',name,'--label',label+'='+ident,'--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--tmpfs','/tmp:rw,noexec,nosuid,size=64m,uid=1000,gid=1000','--tmpfs','/app/data:rw,noexec,nosuid,size=16m,uid=1000,gid=1000','--mount','type=bind,source='+str(guard)+',target=/fixture/no-whatsapp.cjs,readonly','-e','WHATSAPP_TRANSPORT=disabled','-e','APP_ENV=staging','-e','POKEMON_RAID_AUTO_TICK=false','-e','NODE_OPTIONS=--require=/fixture/no-whatsapp.cjs',tag)
   row=inspect('container',name);require(row['Image']==im['Id'] and row['HostConfig']['NetworkMode']=='none' and not row['HostConfig']['PortBindings'] and row['HostConfig']['ReadonlyRootfs'] and not row['HostConfig']['Privileged'] and row['HostConfig']['PidMode'] in ('','private'),'actual-offline-isolation')
   require(all((m['Type']=='bind' and m['Destination']=='/fixture/no-whatsapp.cjs' and not m['RW']) or (m['Type']=='tmpfs' and m['Destination'] in ('/tmp','/app/data')) for m in row['Mounts']),'actual-no-session-mount')
   deadline=time.monotonic()+180
   health=None
   while time.monotonic()<deadline:
    r=call('exec',name,'node','scripts/healthcheck.js',check=False,timeout=12)
    if r.returncode==0:
     try:health=json.loads(r.stdout.strip().splitlines()[-1])
     except (ValueError,IndexError):health=None
     if health and health.get('whatsapp')=='DISABLED' and health.get('chromium') is False:break
    if not inspect('container',name)['State']['Running']:break
    time.sleep(1)
   logs=call('logs',name,check=False).stdout
   # stdout only contains fixed expected guard marker checks, not raw app logs.
   require(health and health.get('status')=='ok' and health.get('whatsapp')=='DISABLED' and health.get('chromium') is False,'actual-disabled-health')
   require(b'OFFLINE_SMOKE_CONSTRUCTOR_GUARD_ARMED' in logs and b'OFFLINE_SMOKE_WHATSAPP_IMPORT_GUARDED' in logs and b'OFFLINE_SMOKE_WHATSAPP_CONSTRUCTOR_REFUSED' not in logs,'actual-wa-constructor-not-used')
   # Inspect the actual container PID namespace, never host ps syntax.
   # Only a disappearing PID is ignored; any other read failure refuses.
   proc="const fs=require('node:fs');let node=0,browser=0,count=0;for(const p of fs.readdirSync('/proc')){if(!/^[0-9]+$/.test(p))continue;try{const n=fs.readFileSync('/proc/'+p+'/comm','utf8').trim();count++;if(n==='node')node++;if(/chrom(e|ium)|puppeteer/i.test(n))browser++;}catch(e){if(e.code!=='ENOENT'&&e.code!=='ESRCH')throw e;}}console.log(JSON.stringify({node,browser,count}));"
   lines=call('exec',name,'node','-e',proc).stdout.decode().splitlines()
   require(lines[0]=='OFFLINE_SMOKE_CONSTRUCTOR_GUARD_ARMED','actual-proc-guard')
   inventory=json.loads(lines[-1]);require(set(inventory)=={'node','browser','count'} and inventory['node']>=1 and inventory['browser']==0 and inventory['count']>=1,'actual-no-chromium-process')
   lines=call('exec',name,'node','-p',"require('./package.json').version").stdout.decode().splitlines()
   require(lines==['OFFLINE_SMOKE_CONSTRUCTOR_GUARD_ARMED',version],'actual-version')
   print('ACTUAL_PUBLIC_SOURCE_DISABLED_TRANSPORT_PASS',version,source,im['Id'],flush=True)
  finally:
   row=inspect('container',name)
   if row:
    require(row['Config']['Labels'][label]==ident,'actual-cleanup-label');call('rm','-f',name)
   im=inspect('image',tag)
   if im:
    require(im['Config']['Labels'][label]==ident,'actual-cleanup-image');call('image','rm',tag,check=False)
 require(len(images)==2 and images[0]!=images[1],'actual-distinct-public-images')
 print('ACTUAL_PUBLIC_SOURCE_TWO_DISTINCT_OFFLINE_IMAGES_PASS',flush=True)
if __name__=='__main__':
 try:smoke()
 except Exception as exc:
  import traceback
  reason=str(exc) if isinstance(exc,ValueError) and re.fullmatch('[a-z][a-z0-9-]{1,100}',str(exc)) else ''
  print('ACTUAL_OFFLINE_SMOKE_REFUSED',type(exc).__name__,reason,[(pathlib.Path(f.filename).name,f.lineno,f.name) for f in traceback.extract_tb(exc.__traceback__)][-8:],flush=True);raise SystemExit(2)
