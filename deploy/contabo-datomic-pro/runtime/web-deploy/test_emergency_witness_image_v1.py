import unittest,io,tarfile,subprocess,copy,os,tempfile,uuid,json,gzip,time
from unittest.mock import patch
from pathlib import Path
from emergency_witness_image_v1 import *

class Fixture(unittest.TestCase):
 def setUp(self):
  root=Path(__file__).resolve().parents[4];self.new=(root/PATH.removeprefix('app/')).read_bytes();self.old=(Path(__file__).resolve().parent/'test_fixtures/emergency-prior-supervisor.cjs').read_bytes();self.assertEqual(sha(self.old),OLD)
  self.req={k:'a'*64 for k in FIELDS if k.endswith('Sha256')};self.req.update(protocol=PROTOCOL,priorSourceSha=BASE_SOURCE,reviewedSourceSha=FIXED_SOURCE,version='v0.24.5',oldNodeImage=BASE_IMAGE,oldSupervisorSha256=OLD,newSupervisorSha256=NEW,releaseAuthority=False)
  self.parent={'Id':BASE_IMAGE,'Architecture':'amd64','Os':'linux','RootFS':{'Layers':['sha256:'+'a'*64]},'Config':{'User':'1000:1000'}}
  self.child=copy.deepcopy(self.parent);self.child['Id']='sha256:'+'b'*64
  self.meta={k:(0,0,0o755,0) for k in ['app','app/src','app/src/js','app/src/js/runtime']}
 def layer(self,mutate=None):
  b=io.BytesIO()
  with tarfile.open(fileobj=b,mode='w',format=tarfile.USTAR_FORMAT) as t:
   m=tarfile.TarInfo(PATH);m.uid=m.gid=1000;m.mode=0o444;m.size=len(self.new);t.addfile(m,io.BytesIO(self.new))
   if mutate:mutate(t)
  raw=b.getvalue();self.child['RootFS']['Layers']=self.parent['RootFS']['Layers']+['sha256:'+sha(raw)];return raw
 def test_review_and_exact_layer(self):
  dockerfile=verify_review(self.req,self.old,self.new);self.assertEqual(dockerfile.count(b'COPY'),1);self.assertNotIn(b'RUN',dockerfile)
  r=validate_result(self.parent,self.child,self.layer(),self.new,self.meta);self.assertFalse(r['releaseAuthority']);self.assertEqual(r['oldImage'],BASE_IMAGE)
 def test_scope_and_unchanged_image(self):
  for k,v in [('version','v0.24.6'),('reviewedSourceSha','f'*40),('releaseAuthority',True)]:
   with self.assertRaises(Exception):verify_review({**self.req,k:v},self.old,self.new)
  with self.assertRaises(Exception):verify_review(self.req,self.old,b'bad')
  with self.assertRaises(Exception):validate_result(self.parent,self.parent,self.layer(),self.new,self.meta)
 def test_extra_path_and_directory_drift_refused(self):
  def extra(t):
   m=tarfile.TarInfo('app/target/main.js');m.size=1;t.addfile(m,io.BytesIO(b'x'))
  with self.assertRaises(Exception):validate_result(self.parent,self.child,self.layer(extra),self.new,self.meta)
  def drift(t):
   m=tarfile.TarInfo('app/src');m.type=tarfile.DIRTYPE;m.mode=0o777;t.addfile(m)
  with self.assertRaises(Exception):validate_result(self.parent,self.child,self.layer(drift),self.new,self.meta)
 def test_layer_config_drift(self):
  raw=self.layer();self.child['Config']['Env']=['UNREVIEWED=true']
  with self.assertRaises(Exception):validate_result(self.parent,self.child,raw,self.new,self.meta)

 @unittest.skipUnless(os.environ.get('ODISSEU_ACTUAL_EMERGENCY_COPY_FIXTURE')=='1','explicit disposable local Docker fixture')
 def test_actual_linux_docker_copy_layer(self):
  import emergency_witness_image_v1 as m
  tag='odisseu-emergency-witness-test-'+uuid.uuid4().hex[:12];base=tag+':base';child=tag+':child'
  with tempfile.TemporaryDirectory() as tmp:
   d=Path(tmp);a=d/'base';b=d/'child';a.mkdir();b.mkdir()
   (a/'old.cjs').write_bytes(self.old);(a/'sentinel').write_bytes(b'unchanged game fixture')
   (a/'Dockerfile').write_text('FROM scratch\nCOPY old.cjs /'+PATH+'\nCOPY sentinel /app/target/main.js\nUSER 1000:1000\n')
   (b/'supervisor.cjs').write_bytes(self.new);(b/'supervisor.cjs').chmod(0o444)
   (b/'Dockerfile').write_bytes(verify_review(self.req,self.old,self.new).replace(BASE_TAG.encode(),base.encode()))
   try:
    for x,t in [(a,base),(b,child)]:
     if t==child:started=int(time.time())-1
     subprocess.run(['docker','build','--platform','linux/amd64','--pull=false','--no-cache','--network=none','-q','-t',t,str(x)],check=True,stdout=subprocess.DEVNULL)
    def inspect(t):return json.loads(subprocess.check_output(['docker','image','inspect',t]))[0]
    finished=int(time.time())+1
    parent,new_image=inspect(base),inspect(child)
    f=d/'image.tar';subprocess.run(['docker','image','save','-o',str(f),child],check=True)
    with tarfile.open(f) as t:
     ls=json.load(t.extractfile('manifest.json'))[0]['Layers'];meta={}
     for n in ls[:-1]:
      raw=t.extractfile(n).read();raw=gzip.decompress(raw) if raw[:2]==b'\x1f\x8b' else raw
      with tarfile.open(fileobj=io.BytesIO(raw)) as layer:
       for x in layer:
        if x.isdir() and x.name in self.meta:meta[x.name]=(x.uid,x.gid,x.mode,x.mtime)
     raw=t.extractfile(ls[-1]).read();raw=gzip.decompress(raw) if raw[:2]==b'\x1f\x8b' else raw
    f.chmod(0o600)
    actual_old,actual_layer,actual_meta=inspect_saved_image(f.resolve(),parent,new_image,self.new,owner_uid=os.getuid());self.assertEqual(actual_old,self.old);self.assertEqual(actual_layer,raw);self.assertEqual(actual_meta,meta)
    with patch.object(m,'BASE_IMAGE',parent['Id']):result=validate_result(parent,new_image,raw,self.new,meta,(started,finished))
    self.assertFalse(result['releaseAuthority']);print('ACTUAL_LINUX_DOCKER_EMERGENCY_SINGLE_SUPERVISOR_COPY_LAYER_PASS')
   finally:
    for x in [child,base]:subprocess.run(['docker','image','rm',x],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
