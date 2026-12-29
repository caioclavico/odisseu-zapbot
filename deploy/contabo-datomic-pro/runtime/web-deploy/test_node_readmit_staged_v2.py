import copy,os,pathlib,tempfile,unittest
from node_readmit_staged_v2 import *
from test_lifecycle_v2 import live,plan,candidate,H,I
from plan_contract import Refused

def container(cid,image):
 return {'Id':cid,'Image':image,'State':{'Status':'exited','Running':False,'Pid':0,'OOMKilled':False},'RestartCount':0,
  'Config':{'User':'1000:1000','Entrypoint':['/usr/bin/tini'],'Cmd':['--','node','/app/src/js/runtime/contabo-supervised-node.cjs'],'Env':['SYNTHETIC=true']},
  'HostConfig':{'ReadonlyRootfs':True,'LogConfig':{'Type':'none'},'RestartPolicy':{'Name':'no'},'CapDrop':['ALL'],'Privileged':False,'Memory':2560*1024*1024,'NanoCpus':2500000000,'PidsLimit':512,'ShmSize':256*1024*1024,'SecurityOpt':['no-new-privileges:true','seccomp='+SECCOMP]},
  'Mounts':[{'Type':'bind','Source':k,'Destination':v[0],'RW':v[1]} for k,v in PUBLIC_MOUNTS.items()]}
class FakeDocker:
 def __init__(self,n,old):
  self.old=old;self.n=n;self.calls=[];self.containers={cid:container(cid,I('a') if cid==n else I('b')) for cid in old.values()};self.new=H('9')
 def inspect(self,k,cid):
  if k=='container':return copy.deepcopy(self.containers[cid])
  return {'Id':cid,'Architecture':'amd64','Os':'linux','Config':{},'RootFS':{'Layers':[I('7')]+([I('8')] if cid==I('d') else [])}}
 def call(self,*args):
  self.calls.append(args)
  if args[0]=='create':
   assert '--env-file' in args and not '--env' in args
   self.containers[self.new]=container(self.new,I('d'))
   return self.new.encode()
  assert args[:2]==('network','connect');return b''
class StageNodeTest(unittest.TestCase):
 def setUp(self):
  from root_node_controls_v2 import ROLES
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=pathlib.Path(t.name).resolve()
  self.top={'roles':{k:{'id':H(str(i+1)),'image_id':I('a') if k=='node' else I('b')} for i,k in enumerate(ROLES)},'networks':{'app':H('7'),'egress':H('8')}}
  self.p=plan(live(),candidate(live('v0.24.5','d','d')));self.p['current']['topologySha256']=sha(canonical(self.top))
  self.old=roles(self.top);self.docker=FakeDocker(self.old['node'],self.old)
  self.source={'instance_id':'synthetic','name':'source','zone':'zone'}
  self.s={'source':{**self.source,'status':'TERMINATED','attachedDiskCount':0},'controllerInactive':True,'frameAbsent':True,'drainVerified':True,'topologySha256':self.p['current']['topologySha256'],'enrollmentSha256':self.p['current']['enrollmentSha256'],'claimSha256':self.p['current']['claimSha256'],'holdersStopped':self.old}
 def stage(self):return stage_node(self.p,self.top,self.root,lambda:copy.deepcopy(self.s),self.source,self.docker,
  lambda p,old_node:p['roles']['node']['id']==self.docker.new and old_node==self.old['node'],lambda *a:False,lambda *a:True,owner_uid=os.getuid())
 def test_inert_new_node_and_unchanged_old(self):
  self.assertTrue(matches(HEX64,self.stage()));self.assertIn(self.old['node'],self.docker.containers)
  self.assertEqual([c[0] for c in self.docker.calls],['create','network'])
  self.assertFalse((self.root/'node-build.env').exists())
  self.assertTrue((self.root/'node-staged.json').exists())
 def test_gcp_and_foreign_holder_refuse_before_create(self):
  self.s['source']['attachedDiskCount']=1
  with self.assertRaises(Refused):self.stage()
  self.assertEqual(self.docker.calls,[])
  self.s['source']['attachedDiskCount']=0
  self.docker.containers[self.old['node']]['Id']=H('c')
  with self.assertRaises(Refused):self.stage()
  self.assertEqual(self.docker.calls,[])
if __name__=='__main__':unittest.main()
