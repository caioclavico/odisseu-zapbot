import copy,os,pathlib,tempfile,unittest
from root_node_controls_v2 import *
from test_lifecycle_v2 import H,I,R,live,plan,candidate
from plan_contract import Refused

class RootControlsTest(unittest.TestCase):
 def setUp(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.d=pathlib.Path(t.name).resolve()
  self.stage=self.d/'ban-0244-v1';self.stage.mkdir(mode=0o700)
  self.top={'roles':{k:{'id':H(str(i+1)),'image_id':I('a') if k=='node' else I('b')} for i,k in enumerate(ROLES)}}
  self.p=plan(live(),candidate(live('v0.24.5','d','d')));self.p['current']['topologySha256']=sha(canonical(self.top))
  self.pins=HostPins(H('1'),self.p['current']['enrollmentSha256'],self.p['current']['claimSha256'],sha(canonical(self.top)),self.stage.name,H('2'),H('3'),H('4'),H('5'))
  self.source={'instance_id':'synthetic','zone':'zone','name':'source'}
  self.s={'hostSha256':self.pins.host_sha,'enrollmentSha256':self.pins.enrollment,'claimSha256':self.pins.claim,
    'topologySha256':self.pins.topology,'stage':self.pins.stage,'controllerSha256':self.pins.controller_sha,
    'releaseProofSha256':self.pins.release_proof_sha,'exporterSha256':self.pins.exporter_sha,'schemaSha256':self.pins.schema_sha,
    'source':{**self.source,'status':'TERMINATED','attachedDiskCount':0},'topology':self.top,'controllerPid':10,
    'controllerActive':True,'writerPid':20,'ready':True,'witnessFresh':True,'releaseMarker':True}
  self.calls=[];self.phase='open';self.writer=roles(self.top)['writer']
 def http(self,pid,mode):
  self.calls.append((pid,mode))
  if mode=='enter':self.phase='quiescent'
  if mode=='freeze':self.phase='frozen'
  return {'phase':self.phase,'activeReads':0,'activeWrites':0,'failedWrites':0,'admittedWrites':5,'completedWrites':5}
 def service(self):return {'active':not (self.stage/'REVOKED').exists(),'pid':10,'stage':self.stage.name,'writerPid':20,'writerId':self.writer}
 def run_drain(self,source=None):
  return drain_verified(self.p,self.pins,self.d/'archive',self.stage,lambda:copy.deepcopy(self.s),self.source,self.http,
    self.service,lambda t:{'holdersStopped':roles(t),'frameAbsent':True,'topologyVerified':True,'writerFrozen':True,'nodeQuiescent':True},
    stop=lambda u:self.calls.append(u),source_observe=source or (lambda:copy.deepcopy(self.s['source'])),owner_uid=os.getuid(),pause=lambda n:None)
 def test_single_drain_and_revoke_exact(self):
  self.assertTrue(matches(HEX64,self.run_drain()));self.assertTrue((self.stage/'REVOKED').is_file())
  self.assertEqual(self.calls.count((20,'enter')),1);self.assertEqual(self.calls.count((20,'freeze')),1)
  with self.assertRaises(Refused):self.run_drain()
 def test_foreign_holder_or_source_change_refuses(self):
  self.s['topology']['roles']['node']['id']=H('9')
  with self.assertRaises(Refused):self.run_drain()
  self.assertEqual(self.calls,[])
 def test_source_before_enter_refuses_without_enter(self):
  with self.assertRaises(Refused):self.run_drain(lambda:{**self.s['source'],'status':'RUNNING'})
  self.assertNotIn((20,'enter'),self.calls);self.assertFalse((self.stage/'REVOKED').exists())
 def test_systemd_execstart_suffix_and_extra_args_refused(self):
  path='/opt/odisseu-contabo-production/cutover/'+self.pins.stage+'/controller.py'
  raw='{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -I -B '+path+' ; ignore_errors=no ; start_time=fixture }'
  self.assertEqual(str(exact_exec_start(raw,self.pins)),path)
  for bad in (raw.replace(path,path+'.bak'),raw.replace(path,path+' --other'),raw.replace('path=/usr/bin/python3','path=/bin/bash'),raw+' { path=other }'):
   with self.assertRaises(Refused):exact_exec_start(bad,self.pins)
 def test_repin_only_literals(self):
  old=dict(zip(PIN_FIELDS,[H(str(x)) for x in range(1,5)]+[I('5')]))
  new=dict(zip(PIN_FIELDS,[H(str(x)) for x in range(6,10)]+[I('a')]))
  raw='\n'.join(k+'='+repr(v) for k,v in old.items()).encode()
  self.assertNotEqual(repin_source(raw,old,new),raw)
  with self.assertRaises(Refused):repin_source(raw+b'\n#'+old['node'].encode(),old,new)
  with self.assertRaises(Refused):repin_source(raw,old,{**new,'claimSha256':old['node']})
if __name__=='__main__':unittest.main()
