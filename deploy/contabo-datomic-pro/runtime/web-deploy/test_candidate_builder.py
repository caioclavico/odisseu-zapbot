import pathlib,tempfile,os,unittest,subprocess
from node_patch import *
from candidate_builder import build_candidate
import test_node_patch
from plan_contract import Refused
class Docker:
 def __init__(self,live,parent,candidate,change=False):
  self.live=live;self.parent=parent;self.candidate=candidate;self.tags={};self.built=False;self.change=change
 def read_live(self,node,path):return self.live[path]
 def inspect(self,kind,ref):
  if ref==self.parent['Id'] or ref.startswith('odisseu-node-runtime:sealed-base-'):return self.parent
  if self.built:return {**self.candidate,'Config':{'User':'0:0'}} if self.change else self.candidate
  raise subprocess.CalledProcessError(1,['docker','image','inspect'])
 def tag(self,image,tag):self.tags[tag]=image
 def build(self,base,tag,ctx):
  assert all(x.startswith(('COPY ','FROM ')) for x in (ctx/'Dockerfile').read_text().splitlines())
  self.built=True
class BuilderTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
  self.d=pathlib.Path(self.tmp.name).resolve();os.chmod(self.d,0o700)
  f=test_node_patch.PatchTests();f.setUp();self.artifact,self.ticket=f.artifact();self.parent={'Id':'sha256:'+'1'*64,'Architecture':'amd64','Os':'linux','Config':{'User':'1000:1000'},'RootFS':{'Layers':['x']}}
  self.candidate={**self.parent,'Id':'sha256:'+'2'*64,'RootFS':{'Layers':['x','y']}}
  self.docker=Docker(f.live,self.parent,self.candidate)
  self.state={'node':'a'*64,'nodeImage':self.parent['Id'],'writerImage':'sha256:'+'3'*64,'enrollmentSha256':'b'*64,'claimSha256':'c'*64,'topologySha256':'d'*64,'version':'v0.24.3'}
 def test_build_only_exact_copy_and_preserved_writer(self):
  proof=build_candidate(self.d,self.ticket,self.artifact,lambda:self.state,self.docker,os.getuid())
  self.assertEqual(proof['imageId'],self.candidate['Id']);self.assertEqual(proof['writerImage'],self.state['writerImage']);self.assertFalse(proof['releaseAuthority'])
  with self.assertRaises(Refused):build_candidate(self.d,self.ticket,self.artifact,lambda:self.state,self.docker,os.getuid())
 def test_reject_liveness_drift_and_derivative_config(self):
  self.docker.change=True
  with self.assertRaises(Refused):build_candidate(self.d,self.ticket,self.artifact,lambda:self.state,self.docker,os.getuid())
  stage=self.d/self.ticket['sourceSha'];self.assertTrue((stage/'intent.json').exists());self.assertFalse((stage/'built.json').exists())
if __name__=='__main__':unittest.main()
