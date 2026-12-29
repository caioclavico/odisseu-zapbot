"""Local immutable COPY-only builder. No container start, no runtime mutation.

The installed runtime guard is supplied by trusted local code, not the ticket.
Root executable must bind guard to current controller, topology, source fence,
node image, and native witness. Compile/test artifacts are public source only.
"""
import hashlib,json,os,pathlib,re,stat,subprocess,tempfile
from plan_contract import canonical,require,sha,matches,HEX64,IMAGE,HEX40
from node_patch import get_pack,patch,FIXED_PATHS
DOCKER=['/usr/bin/docker','--host','unix:///var/run/docker.sock']
DEST_NAMES=dict(zip(FIXED_PATHS,('main.js','group-admin.cjs','package.json','package-lock.json','CHANGELOG.md')))
MAX_LIVE_FILE=16*1024*1024

class LocalDocker:
 def call(self,*args,timeout=45):
  return subprocess.check_output(DOCKER+list(args),timeout=timeout,stderr=subprocess.DEVNULL)
 def inspect(self,kind,ref):
  return json.loads(self.call(kind,'inspect',ref))[0]
 def read_live(self,node,path):
  require(path in FIXED_PATHS and matches(HEX64,node),'live-path')
  size=self.call('exec',node,'/usr/bin/stat','-c','%s',path).strip()
  require(re.fullmatch(rb'[0-9]+',size) and 0<int(size)<=MAX_LIVE_FILE,'live-file-size')
  raw=self.call('exec',node,'/bin/cat',path)
  require(len(raw)==int(size),'live-file-changed');return raw
 def build(self,base,tag,folder):
  # No network, pull, RUN, mount or executable from the patch artifact.
  with (folder/'build.log').open('xb') as log:
   proc=subprocess.run(['/usr/bin/nice','-n','15']+DOCKER+['build','--pull=false','--network=none','--platform=linux/amd64','-t',tag,str(folder)],stdout=log,stderr=subprocess.STDOUT,timeout=180)
  require(proc.returncode==0,'candidate-build-refused')
 def tag(self,image,tag):
  try:current=self.inspect('image',tag)
  except subprocess.CalledProcessError:current=None
  if current is None:self.call('tag',image,tag)
  require(self.inspect('image',tag)['Id']==image,'base-tag-drift')

def exclusive(path,b,mode=0o400):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
 with os.fdopen(fd,'wb') as f:f.write(b);f.flush();os.fchmod(f.fileno(),mode);os.fsync(f.fileno())
 return sha(b)
def sync(p):
 fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
def same_runtime_config(a,b):
 fields=('User','Entrypoint','Cmd','WorkingDir','Env','ExposedPorts','Healthcheck','Labels','StopSignal','Volumes')
 return b['Id']!=a['Id'] and b['Architecture']=='amd64' and b['Os']=='linux' and b['RootFS']['Layers'][:len(a['RootFS']['Layers'])]==a['RootFS']['Layers'] and all(a['Config'].get(k)==b['Config'].get(k) for k in fields)
def build_candidate(directory,ticket,artifact,guard,docker=None,owner_uid=0):
 """Guard returns exact local trusted public commitments on every call."""
 docker=LocalDocker() if docker is None else docker
 d=pathlib.Path(directory);s=d.lstat();require(d.resolve()==d and stat.S_ISDIR(s.st_mode) and s.st_uid==owner_uid and stat.S_IMODE(s.st_mode)==0o700,'candidate-directory')
 state=guard()
 require(set(state)=={'node','nodeImage','writerImage','enrollmentSha256','claimSha256','topologySha256','version'} and state['version']=='v0.24.3' and matches(HEX64,state['node']) and all(matches(IMAGE,state[k]) for k in ('nodeImage','writerImage')) and all(matches(HEX64,state[k]) for k in ('enrollmentSha256','claimSha256','topologySha256')),'active-guard')
 pack=get_pack(artifact,ticket)
 live={path:docker.read_live(state['node'],path) for path in FIXED_PATHS}
 require(guard()==state,'prebuild-drift')
 files,fixture=patch(live,pack)
 parent=docker.inspect('image',state['nodeImage']);require(parent['Id']==state['nodeImage'] and parent['Architecture']=='amd64' and parent['Os']=='linux' and parent['Config']['User']=='1000:1000','parent-image')
 require(matches(HEX40,ticket['sourceSha']),'source-sha')
 stage=d/ticket['sourceSha'];require(not os.path.lexists(stage),'candidate-already-attempted')
 stage.mkdir(mode=0o700)
 # Intent must survive a refused build, preventing blind retry.
 exclusive(stage/'intent.json',canonical({'sourceSha':ticket['sourceSha'],'artifactSha256':ticket['artifactSha256'],'live':state,'releaseAuthority':False}));sync(stage)
 ctx=stage/'context';ctx.mkdir(mode=0o700)
 base='odisseu-node-runtime:sealed-base-'+state['nodeImage'][7:23]
 tag='odisseu-node-runtime:sealed-'+ticket['sourceSha']
 docker.tag(state['nodeImage'],base)
 dockerfile='FROM '+base+'\n'
 for path in FIXED_PATHS:
  n=DEST_NAMES[path];exclusive(ctx/n,files[path],0o444);dockerfile+='COPY --chown=1000:1000 '+n+' '+path+'\n'
 exclusive(ctx/'Dockerfile',dockerfile.encode(),0o444)
 exclusive(stage/'fixture.cjs',fixture,0o444)
 try:docker.inspect('image',tag)
 except (subprocess.CalledProcessError,KeyError):pass
 else:require(False,'candidate-tag-exists')
 require(guard()==state,'build-guard')
 docker.build(base,tag,ctx);img=docker.inspect('image',tag)
 require(same_runtime_config(parent,img) and guard()==state,'postbuild-drift')
 proof={'status':'PUBLIC_SOURCE_NODE_CANDIDATE_BUILT_NO_RELEASE','sourceSha':ticket['sourceSha'],'artifactSha256':ticket['artifactSha256'],'version':ticket['version'],'parentImage':state['nodeImage'],'imageId':img['Id'],'writerImage':state['writerImage'],'enrollmentSha256':state['enrollmentSha256'],'claimSha256':state['claimSha256'],'topologySha256':state['topologySha256'],'files':{k:sha(v) for k,v in files.items()},'fixtureSha256':sha(fixture),'releaseAuthority':False}
 exclusive(stage/'built.json',canonical(proof));sync(stage);sync(d);return proof
