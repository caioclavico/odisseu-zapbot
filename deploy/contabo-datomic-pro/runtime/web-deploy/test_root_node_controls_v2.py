import copy,os,pathlib,tempfile,unittest,stat,types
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
  self.binding={'controllerPid':10,'invocationId':'a'*32,'startTicks':99,'observedAtUs':99,'controllerSha256':self.pins.controller_sha,'execStartSha256':sha(('/usr/bin/python3 -I -B /opt/odisseu-contabo-production/cutover/'+self.pins.stage+'/controller.py').encode())}
 def http(self,pid,mode):
  self.calls.append((pid,mode))
  if mode=='enter':self.phase='quiescent'
  if mode=='freeze':self.phase='frozen'
  return {'phase':self.phase,'activeReads':0,'activeWrites':0,'failedWrites':0,'admittedWrites':5,'completedWrites':5}
 def service(self):
  if not (self.stage/'REVOKED').exists():return self.svc('active',10,20)
  return self.svc('inactive',0,0)
 def svc(self,state,ctrl,pid,**other):
  return {'state':state,'pid':ctrl,'stage':self.stage.name,'result':'success','writerPid':pid,'writerId':self.writer,'writerRunning':pid>0,**({'stopEvidenceSha256':H('a')} if state=='inactive' else {}),**other}
 def sequence(self,rows):
  previous=self.service;queue=iter(rows);last=self.svc('inactive',0,0)
  def observe():
   if not (self.stage/'REVOKED').exists():return previous()
   return next(queue,last)
  self.service=observe
 def run_drain(self,source=None,prepared=None):
  return drain_verified(self.p,self.pins,self.d/'archive',self.stage,lambda:copy.deepcopy(self.s),self.source,self.http,
    self.service,prepared or (lambda t:{'holdersStopped':roles(t),'frameAbsent':True,'topologyVerified':True,'writerFrozen':True,'nodeQuiescent':True}),
    stop=lambda u:self.calls.append(u),bind_controller=lambda _:copy.deepcopy(self.binding),revocation_service=lambda _:self.service(),source_observe=source or (lambda:copy.deepcopy(self.s['source'])),owner_uid=os.getuid(),pause=lambda n:None)
 def test_single_drain_and_revoke_exact(self):
  self.assertTrue(matches(HEX64,self.run_drain()));self.assertTrue((self.stage/'REVOKED').is_file())
  self.assertEqual(self.calls.count((20,'enter')),1);self.assertEqual(self.calls.count((20,'freeze')),1)
  with self.assertRaises(Refused):self.run_drain()
 def test_intentional_writer_shutdown_while_controller_still_active(self):
  self.sequence([self.svc('active',10,20),self.svc('active',10,0),self.svc('deactivating',10,0),self.svc('deactivating',0,0),self.svc('inactive',0,0)])
  self.assertTrue(matches(HEX64,self.run_drain()))
  self.assertEqual(self.calls.count((20,'enter')),1);self.assertEqual(self.calls.count((20,'freeze')),1)
  self.assertTrue((self.d/'archive'/'drained.json').exists())
 def test_failure_after_revocation_preserves_drain_and_refuses_receipt(self):
  self.sequence([self.svc('active',10,0),self.svc('active',10,21)])
  with self.assertRaises(Refused):self.run_drain()
  self.assertTrue((self.stage/'REVOKED').exists());self.assertTrue((self.d/'archive'/'drain.json').exists())
  self.assertFalse((self.d/'archive'/'drained.json').exists())
  with self.assertRaises(Refused):self.run_drain()
  self.assertEqual(self.calls.count((20,'enter')),1);self.assertEqual(self.calls.count((20,'freeze')),1)
 def test_controller_restart_after_revocation_refuses(self):
  self.sequence([self.svc('deactivating',10,0),self.svc('active',10,0)])
  with self.assertRaises(Refused):self.run_drain()
  self.assertFalse((self.d/'archive'/'drained.json').exists())
 def test_inactive_controller_with_live_writer_refuses(self):
  self.sequence([self.svc('inactive',0,20)])
  with self.assertRaises(Refused):self.run_drain()
  self.assertFalse((self.d/'archive'/'drained.json').exists())
 def test_post_revocation_prepared_failure_not_completed(self):
  with self.assertRaises(Refused):self.run_drain(prepared=lambda _: {'frameAbsent':False})
  self.assertTrue((self.d/'archive'/'drain.json').exists());self.assertTrue((self.stage/'REVOKED').exists())
  self.assertFalse((self.d/'archive'/'drained.json').exists())
 def test_post_revocation_controller_drift_refuses(self):
  self.sequence([self.svc('inactive',0,0),self.svc('active',11,21)])
  with self.assertRaises(Refused):self.run_drain()
  self.assertFalse((self.d/'archive'/'drained.json').exists())
 def test_foreign_holder_or_source_change_refuses(self):
  self.s['topology']['roles']['node']['id']=H('9')
  with self.assertRaises(Refused):self.run_drain()
  self.assertEqual(self.calls,[])
 def test_source_before_enter_refuses_without_enter(self):
  with self.assertRaises(Refused):self.run_drain(lambda:{**self.s['source'],'status':'RUNNING'})
  self.assertNotIn((20,'enter'),self.calls);self.assertFalse((self.stage/'REVOKED').exists())
 def test_linux_adapter_admits_only_exact_stop_states(self):
  from unittest.mock import patch
  op=object.__new__(LinuxOps);op.pins=self.pins;op.writer_id=self.writer
  path='/opt/odisseu-contabo-production/cutover/'+self.pins.stage+'/controller.py'
  raw='{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -I -B '+path+' ; ignore_errors=no }'
  body=b'fixture-controller';op.pins=HostPins(self.pins.host_sha,self.pins.enrollment,self.pins.claim,self.pins.topology,self.pins.stage,sha(body),self.pins.release_proof_sha,self.pins.exporter_sha,self.pins.schema_sha)
  w={'Running':False,'Pid':0,'Status':'exited','Restarting':False,'Paused':False,'Dead':False,'OOMKilled':False}
  def sample(state,ctrl,writer,result='success',execstart=raw):
   op.run=lambda *args: ('LoadState=loaded\nActiveState='+state+'\nMainPID='+str(ctrl)+'\nResult='+result+'\nExecStart='+execstart+'\n').encode()
   op.inspect=lambda cid: {'Id':cid,'State':writer}
   with patch('root_node_controls_v2.read_exact',return_value=body):return op.service()
  self.assertEqual(sample('active',10,w),self.svc('active',10,0))
  self.assertEqual(sample('deactivating',0,w),self.svc('deactivating',0,0))
  self.assertEqual(sample('inactive',0,w),{k:v for k,v in self.svc('inactive',0,0).items() if k!='stopEvidenceSha256'})
  for bad in (dict(w,Restarting=True),dict(w,OOMKilled=True),dict(w,Paused=True),dict(w,Pid=22),dict(w,Status='created'),dict(w,Dead=True)):
   with self.assertRaises(Refused):sample('deactivating',10,bad)
  with self.assertRaises(Refused):sample('failed',0,w)
  with self.assertRaises(Refused):sample('inactive',0,w,'exit-code')
  with self.assertRaises(Refused):sample('inactive',0,w,execstart=raw.replace(path,path+'.other'))
 def test_unloaded_transient_controller_requires_exact_terminal(self):
  from unittest.mock import patch
  op=object.__new__(LinuxOps);op.pins=self.pins;op.writer_id=self.writer
  body=b'controller-fixture';op.pins=HostPins(self.pins.host_sha,self.pins.enrollment,self.pins.claim,self.pins.topology,self.pins.stage,sha(body),self.pins.release_proof_sha,self.pins.exporter_sha,self.pins.schema_sha)
  bind={**self.binding,'controllerSha256':sha(body)}
  writer={'Running':False,'Pid':0,'Status':'exited','Restarting':False,'Paused':False,'Dead':False,'OOMKilled':False}
  fields={'LoadState':'not-found','ActiveState':'inactive','SubState':'dead'}
  row={'_SYSTEMD_UNIT':UNIT,'_SYSTEMD_INVOCATION_ID':bind['invocationId'],'_PID':'10','_UID':'0','MESSAGE':'STEADY_CONTROLLER_FENCED_NO_RELEASE','__REALTIME_TIMESTAMP':'100','__CURSOR':'synthetic-cursor'}
  manager={'_PID':'1','_UID':'0','UNIT':UNIT,'INVOCATION_ID':bind['invocationId'],'MESSAGE_ID':'7ad2d189f7e94e70a38c781354912448','__REALTIME_TIMESTAMP':'101','__CURSOR':'synthetic-manager'}
  op.inspect=lambda cid:{'Id':cid,'State':writer}
  def sample(f=fields,r=row,proc=None,m=manager):
   op.fields=lambda:f;op.run=lambda args,*a:canonical(m if '_PID=1' in args else r)+b'\n'
   with patch('root_node_controls_v2.read_exact',return_value=body),patch('root_node_controls_v2.proc_start_ticks',return_value=proc):
    return op.revocation_service(bind)
  v=sample();self.assertEqual(v['state'],'inactive');self.assertTrue(matches(HEX64,v['stopEvidenceSha256']))
  for bad in (dict(fields,LoadState='masked'),dict(fields,Result='exit-code'),dict(fields,ExecMainStatus='2'),dict(fields,MainPID='11'),dict(fields,ExecStart='foreign'),dict(fields,InvocationID='b'*32)):
   with self.assertRaises(Refused):sample(bad)
  for bad in (dict(row,MESSAGE='STEADY_CHECK_REFUSAL topology other'),dict(row,_PID='11'),dict(row,_UID='1000'),dict(row,_SYSTEMD_INVOCATION_ID='b'*32),dict(row,MESSAGE='STEADY_FENCE_STOP_UNCONFIRMED writer')):
   with self.assertRaises(Refused):sample(fields,bad)
  for bad in (dict(manager,MESSAGE_ID='d9b373ed55a64feb8242e02dbe79a49c'),dict(manager,INVOCATION_ID='c'*32),dict(manager,UNIT_RESULT='exit-code'),dict(manager,EXIT_STATUS='3')):
   with self.assertRaises(Refused):sample(m=bad)
  with self.assertRaises(Refused):sample(proc=99)
  op.fields=lambda:fields;op.run=lambda *a:canonical(row)+b'\n'+canonical(dict(row,_SYSTEMD_INVOCATION_ID='c'*32,MESSAGE='other-unit'))+b'\n'
  with patch('root_node_controls_v2.read_exact',return_value=body),patch('root_node_controls_v2.proc_start_ticks',return_value=None):
   with self.assertRaisesRegex(Refused,'host-stop-journal-identity'):op.revocation_service(bind)
 def test_missing_execstart_is_never_accepted_before_revocation(self):
  op=object.__new__(LinuxOps);op.pins=self.pins;op.writer_id=self.writer
  op.fields=lambda:{'LoadState':'not-found','ActiveState':'inactive','SubState':'dead'}
  with self.assertRaisesRegex(Refused,'host-service-execstart-missing'):op.service()
 def test_pending_journal_is_readonly_wait_only(self):
  calls=[]
  def observe():
   if not (self.stage/'REVOKED').exists():return self.svc('active',10,20)
   calls.append(True)
   if len(calls)<=2:raise StopJournalPending('host-stop-manager-success-pending')
   return self.svc('inactive',0,0)
  self.service=observe
  self.assertTrue(matches(HEX64,self.run_drain()))
  self.assertEqual(self.calls.count((20,'enter')),1)
  self.assertEqual(self.calls.count((20,'freeze')),1)
  self.assertEqual(len(calls),4)
 def test_controller_binding_is_durable_before_revocation(self):
  self.run_drain()
  saved=decode((self.d/'archive'/'intent.json').read_bytes())
  self.assertEqual(saved['controllerBinding'],self.binding)
  receipt=decode((self.d/'archive'/'drained.json').read_bytes())
  self.assertEqual(receipt['controllerBindingSha256'],sha(canonical(self.binding)))
  self.assertEqual(receipt['controllerStopEvidenceSha256'],H('a'))
 def test_systemd_execstart_suffix_and_extra_args_refused(self):
  path='/opt/odisseu-contabo-production/cutover/'+self.pins.stage+'/controller.py'
  raw='{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -I -B '+path+' ; ignore_errors=no ; start_time=fixture }'
  self.assertEqual(str(exact_exec_start(raw,self.pins)),path)
  for bad in (raw.replace(path,path+'.bak'),raw.replace(path,path+' --other'),raw.replace('path=/usr/bin/python3','path=/bin/bash'),raw+' { path=other }'):
   with self.assertRaises(Refused):exact_exec_start(bad,self.pins)
 def test_drain_refusal_is_allowlisted_diagnostic_not_authority(self):
  self.assertEqual(drain_refusal(Refused('host-service-execstart-missing'))['reason'],'host-service-execstart-missing')
  for e in (Refused('private-secret'),ValueError('host-service-execstart-missing'),KeyError('secret')):
   r=drain_refusal(e);self.assertIsNone(r['reason']);self.assertFalse(r['releaseAuthority'])
 def test_repin_only_literals(self):
  old=dict(zip(PIN_FIELDS,[H(str(x)) for x in range(1,5)]+[I('5')]))
  new=dict(zip(PIN_FIELDS,[H(str(x)) for x in range(6,10)]+[I('a')]))
  raw='\n'.join(k+'='+repr(v) for k,v in old.items()).encode()
  self.assertNotEqual(repin_source(raw,old,new),raw)
  with self.assertRaises(Refused):repin_source(raw+b'\n#'+old['node'].encode(),old,new)
  with self.assertRaises(Refused):repin_source(raw,old,{**new,'claimSha256':old['node']})
 def test_exact_admitted_token_metadata_and_readonly_bind(self):
  namespace={'stat':stat};exec(TOKEN_METADATA_HELPER,namespace);check=namespace['exact_token_metadata']
  parent={'st_mode':stat.S_IFDIR|0o700,'st_uid':0,'st_gid':0,'st_nlink':2}
  token={'st_mode':stat.S_IFREG|0o444,'st_uid':0,'st_gid':0,'st_nlink':1,'st_size':65}
  self.assertTrue(check(TOKEN_PATH,TOKEN_PATH,types.SimpleNamespace(**parent),types.SimpleNamespace(**token)))
  for k,v in [('st_mode',stat.S_IFDIR|0o755),('st_uid',1),('st_gid',1),('st_nlink',3)]:
   self.assertFalse(check(TOKEN_PATH,TOKEN_PATH,types.SimpleNamespace(**{**parent,k:v}),types.SimpleNamespace(**token)))
  for k,v in [('st_mode',stat.S_IFREG|0o644),('st_mode',stat.S_IFLNK|0o444),('st_uid',1),('st_gid',1),('st_nlink',2),('st_size',64)]:
   self.assertFalse(check(TOKEN_PATH,TOKEN_PATH,types.SimpleNamespace(**parent),types.SimpleNamespace(**{**token,k:v})))
  self.assertFalse(check(TOKEN_PATH,TOKEN_PATH+'.other',types.SimpleNamespace(**parent),types.SimpleNamespace(**token)))
  self.assertFalse(check(TOKEN_PATH+'.other',TOKEN_PATH+'.other',types.SimpleNamespace(**parent),types.SimpleNamespace(**token)))
  mount={'Type':'bind','Destination':TOKEN_BIND,'Source':TOKEN_PATH,'RW':False,'Propagation':'rprivate'}
  self.assertTrue(exact_writer_token_bind({'Mounts':[mount]}))
  for k,v in [('RW',True),('Destination','/run/secrets/other'),('Source','/tmp/other'),('Propagation','shared'),('Type','volume')]:
   with self.assertRaises(Refused):exact_writer_token_bind({'Mounts':[{**mount,k:v}]})
  with self.assertRaises(Refused):exact_writer_token_bind({'Mounts':[mount,mount]})
if __name__=='__main__':unittest.main()
