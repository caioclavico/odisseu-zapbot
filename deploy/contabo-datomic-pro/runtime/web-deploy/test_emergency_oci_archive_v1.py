"""Actual containerd OCI repeated layers and strict negative fixtures."""
import copy,gzip,io,json,os,pathlib,subprocess,tarfile,tempfile,time,unittest,uuid
from unittest.mock import patch
from plan_contract import canonical,sha,Refused
import emergency_witness_image_v1 as legacy
from emergency_oci_archive_v1 import inspect_oci_saved_image,unique_json
HERE=pathlib.Path(__file__).resolve().parent
OLD=(HERE/'test_fixtures/emergency-prior-supervisor.cjs').read_bytes();NEW=(HERE.parents[3]/legacy.PATH.removeprefix('app/')).read_bytes()
OCI_INDEX='application/vnd.oci.image.index.v1+json';OCI_MANIFEST='application/vnd.oci.image.manifest.v1+json';OCI_CONFIG='application/vnd.oci.image.config.v1+json';OCI_LAYER='application/vnd.oci.image.layer.v1.tar+gzip'

def mk_layer(files):
 out=io.BytesIO()
 with tarfile.open(fileobj=out,mode='w',format=tarfile.USTAR_FORMAT) as t:
  for n,b in files:
   x=tarfile.TarInfo(n);x.mtime=1
   if b is None:x.type=tarfile.DIRTYPE;x.mode=0o755;t.addfile(x)
   else:x.uid=x.gid=1000;x.mode=0o444;x.size=len(b);t.addfile(x,io.BytesIO(b))
 return out.getvalue()

def oci(path,tag,raw_layers):
 blobs={}
 def add(raw,media):
  p='blobs/sha256/'+sha(raw);blobs[p]=raw;return {'mediaType':media,'size':len(raw),'digest':'sha256:'+sha(raw)}
 df=['sha256:'+sha(x) for x in raw_layers];ds=[add(gzip.compress(x,mtime=0),OCI_LAYER) for x in raw_layers]
 config={'architecture':'amd64','os':'linux','config':{'User':'1000:1000','Env':['PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin']},'rootfs':{'type':'layers','diff_ids':df},'history':[{'created_by':'fixture'} for _ in df]};c=add(canonical(config),OCI_CONFIG)
 man=add(canonical({'schemaVersion':2,'mediaType':OCI_MANIFEST,'config':c,'layers':ds}),OCI_MANIFEST);idx=add(canonical({'schemaVersion':2,'mediaType':OCI_INDEX,'manifests':[{**man,'platform':{'architecture':'amd64','os':'linux'}}]}),OCI_INDEX)
 outer={'schemaVersion':2,'mediaType':OCI_INDEX,'manifests':[{**idx,'annotations':{'io.containerd.image.name':'docker.io/library/'+tag,'org.opencontainers.image.ref.name':tag.split(':')[-1]}}]}
 names=['blobs/sha256/'+x['digest'][7:] for x in ds];blobs.update({'index.json':canonical(outer),'oci-layout':canonical({'imageLayoutVersion':'1.0.0'}),'manifest.json':canonical([{'Config':'blobs/sha256/'+c['digest'][7:],'RepoTags':[tag],'Layers':names}])})
 write_tar(path,blobs);return {'Id':idx['digest'],'Descriptor':idx,'RootFS':{'Layers':df},'Architecture':'amd64','Os':'linux','Config':{'User':'1000:1000'}}

def write_tar(path,blobs):
 with tarfile.open(path,'w') as t:
  for n,b in blobs.items():
   m=tarfile.TarInfo(n);m.size=len(b);t.addfile(m,io.BytesIO(b))
 os.chmod(path,0o600)

def actual_layers():
 dirs=[('/'.join(legacy.PATH.split('/')[:i]),None) for i in range(1,len(legacy.PATH.split('/')))]
 orig=mk_layer(dirs+[(legacy.PATH,OLD)]);repeat=mk_layer([('fixture-same-layer',b'exact repeat')]);new=mk_layer([(legacy.PATH,NEW)]);return orig,repeat,repeat,new

class TestOCI(unittest.TestCase):
 def test_exact_synthetic_descriptor_repeat_and_negative(self):
  with tempfile.TemporaryDirectory() as td:
   p=pathlib.Path(td).resolve()/'child.tar';layers=actual_layers();child=oci(p,'odisseu-oci-test:synthetic',layers);parent=copy.deepcopy(child);parent['RootFS']['Layers']=parent['RootFS']['Layers'][:-1];parent['Id']='sha256:'+'1'*64
   a,b,c=inspect_oci_saved_image(p,parent,child,NEW,owner_uid=os.getuid());self.assertEqual(a,OLD);self.assertEqual(b,layers[-1]);self.assertEqual(len(c),4)
   with patch.object(legacy,'BASE_IMAGE',parent['Id']):self.assertFalse(legacy.validate_result(parent,child,b,NEW,c)['releaseAuthority'])
   with self.assertRaisesRegex(Refused,'emergency-oci-json-duplicate'):unique_json(b'{"x":1,"x":2}')
   with tarfile.open(p) as t:blobs={x.name:t.extractfile(x).read() for x in t if x.isfile()}
   bad=copy.deepcopy(child);bad['Id']='sha256:'+'2'*64
   with self.assertRaises(Refused):inspect_oci_saved_image(p,parent,bad,NEW,owner_uid=os.getuid())
   q=pathlib.Path(td).resolve()/'bad.tar';row=json.loads(blobs['manifest.json']);row[0]['Layers'].pop(1);write_tar(q,{**blobs,'manifest.json':canonical(row)})
   with self.assertRaisesRegex(Refused,'emergency-oci-compat-binding'):inspect_oci_saved_image(q,parent,child,NEW,owner_uid=os.getuid())
   repeated=json.loads(blobs['manifest.json'])[0]['Layers'][1];raw=blobs[repeated];write_tar(q,{**blobs,repeated:bytes([raw[0]^1])+raw[1:]})
   with self.assertRaisesRegex(Refused,'emergency-oci-layer-blob-digest'):inspect_oci_saved_image(q,parent,child,NEW,owner_uid=os.getuid())
   write_tar(q,blobs)
   with tarfile.open(q,'a') as t:m=tarfile.TarInfo(repeated);m.size=len(raw);t.addfile(m,io.BytesIO(raw))
   with self.assertRaisesRegex(Refused,'emergency-oci-archive-inventory'):inspect_oci_saved_image(q,parent,child,NEW,owner_uid=os.getuid())
 @unittest.skipUnless(os.environ.get('ODISSEU_ACTUAL_OCI_REPEAT_FIXTURE')=='1','explicit disposable actual Docker containerd fixture')
 def test_actual_containerd_repeated_layer_copy(self):
  tag='odisseu-emergency-oci-repeat-'+uuid.uuid4().hex[:12];base=tag+':base';newtag=tag+':child'
  with tempfile.TemporaryDirectory() as td:
   d=pathlib.Path(td).resolve();prior=d/'base.tar';oci(prior,base,actual_layers()[:-1]);ctx=d/'ctx';ctx.mkdir();(ctx/'supervisor.cjs').write_bytes(NEW);(ctx/'supervisor.cjs').chmod(0o444);(ctx/'Dockerfile').write_text('FROM '+base+'\nCOPY --chown=1000:1000 supervisor.cjs /'+legacy.PATH+'\n')
   try:
    subprocess.run(['docker','image','load','-i',str(prior)],check=True,stdout=subprocess.DEVNULL);started=int(time.time())-1
    subprocess.run(['docker','build','--platform','linux/amd64','--pull=false','--no-cache','--network=none','-q','-t',newtag,str(ctx)],check=True,stdout=subprocess.DEVNULL);finished=int(time.time())+1
    def inspect(t):return json.loads(subprocess.check_output(['docker','image','inspect',t]))[0]
    parent,child=inspect(base),inspect(newtag);f=d/'child.tar';subprocess.run(['docker','image','save','-o',str(f),newtag],check=True);f.chmod(0o600)
    with tarfile.open(f) as tar:
     ls=json.load(tar.extractfile('manifest.json'))[0]['Layers'];self.assertEqual(len(ls),4);self.assertEqual(len(set(ls)),3)
    self.assertEqual(child['Descriptor']['digest'],child['Id']);self.assertIn(child['Descriptor']['mediaType'],(OCI_INDEX,OCI_MANIFEST));self.assertEqual(parent['RootFS']['Layers'][1],parent['RootFS']['Layers'][2])
    a,b,c=inspect_oci_saved_image(f,parent,child,NEW,owner_uid=os.getuid());self.assertEqual(a,OLD)
    self.assertEqual({k:parent['Config'].get(k) for k in ('User','Entrypoint','Cmd','WorkingDir','Env','ExposedPorts','Healthcheck','Labels','StopSignal','Volumes')},{k:child['Config'].get(k) for k in ('User','Entrypoint','Cmd','WorkingDir','Env','ExposedPorts','Healthcheck','Labels','StopSignal','Volumes')});
    with patch.object(legacy,'BASE_IMAGE',parent['Id']):r=legacy.validate_result(parent,child,b,NEW,c,(started,finished))
    self.assertFalse(r['releaseAuthority']);print('ACTUAL_LINUX_CONTAINERD_OCI_REPEATED_LAYER_DESCRIPTOR_AND_COPY_PASS')
   finally:
    for t in (newtag,base):subprocess.run(['docker','image','rm',t],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
