"""Actual disposable Linux Docker/PID/cgroup/netns fixture; no production."""
import copy,json,os,pathlib,subprocess,unittest,uuid,time
import coherent_topology_observation as co
from holder_kernel_continuity import KernelContinuityRefused

@unittest.skipUnless(os.environ.get('ODISSEU_COHERENT_DOCKER_FIXTURE')=='1','explicit disposable Linux CI only')
class ActualDocker(unittest.TestCase):
 def test_real_eight_holder_kernel_continuity(self):
  self.assertEqual(os.uname().sysname,'Linux');self.assertEqual(os.geteuid(),0)
  self.assertEqual(os.environ.get('CI'),'true')
  tag='odisseu-coherence-'+uuid.uuid4().hex;ids=[];nets=[];vols=[]
  def docker(*args):
   return subprocess.check_output(['/usr/bin/docker',*args],stderr=subprocess.STDOUT,timeout=45)
  def inspect(cid):return json.loads(docker('inspect',cid))[0]
  try:
   image=json.loads(docker('image','inspect','busybox:1.36.1'))[0]['Id']
   nets=[docker('network','create','--internal','--label','odisseu.test='+tag,tag+'-'+str(i)).decode().strip() for i in range(2)]
   vols=[docker('volume','create','--label','odisseu.test='+tag,tag+'-v'+str(i)).decode().strip() for i in range(2)]
   roles=('node','writer','writer-tunnel','peer','peer-tunnel','native-reader','postgres','transactor')
   for role in roles:
    cid=docker('run','-d','--name',tag+'-'+role,'--label','odisseu.test='+tag,'--network',nets[0],'--mount','type=volume,source='+vols[0]+',target=/fixture-a,readonly','--mount','type=volume,source='+vols[1]+',target=/fixture-b,readonly','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--user','1000:1000',image,'sleep','240').decode().strip()
    ids.append(cid)
   plan={'roles':{role:{'id':cid} for role,cid in zip(roles,ids)}}
   def sample():
    return {'host_id':tag,'host_boot_id':pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'docker_root':'/var/lib/docker','containers':[inspect(cid) for cid in ids],'networks':json.loads(docker('network','inspect',*nets)),'volumes':json.loads(docker('volume','inspect',*vols))}
   good=sample();prior=co.capture(good,plan)
   self.assertEqual(len(prior['kernel']),8)
   # Real daemon metadata, multiple mounts/networks/volumes. Repeated
   # independent inspect + deterministic reversal exercises ordering
   # without changing a single row or trusting a fabricated process.
   for i in range(3):
    actual=sample()
    self.assertTrue(all(len(row['Mounts'])>=2 for row in actual['containers']))
    actual['networks'].reverse();actual['volumes'].reverse();actual['containers'].reverse()
    for row in actual['containers']:row['Mounts'].reverse()
    self.assertEqual(co.capture(actual,plan),prior)
   for mutate,label in (
    (lambda x:x['volumes'][0].update(Driver='other'),'inventory-volumes'),
    (lambda x:x['networks'][0].update(Internal=False),'inventory-networks'),
    (lambda x:x['containers'][0]['Mounts'][0].update(RW=True),'static-Mounts')):
    changed=copy.deepcopy(good);mutate(changed);proof=co.capture(changed,plan)
    self.assertIn(label,co.mismatch_categories(prior,proof));self.assertNotEqual(prior,proof)
   print('ACTUAL_DOCKER_KEYED_COLLECTION_ORDER_AND_DRIFT_PASS')
   # Real unchanged Docker and procfs state. Inject only contradictory
   # container State response to emulate inconsistent concurrent API views.
   bad=copy.deepcopy(good);bad['containers'][0]['State'].update(Running=False,Status='exited',Pid=0)
   self.assertEqual(co.eligible(bad,plan,prior),('node',))
   pidzero=copy.deepcopy(good);pidzero['containers'][0]['State']['Pid']=0
   self.assertEqual(co.eligible(pidzero,plan,prior),('node',))
   self.assertEqual(co.capture(sample(),plan),prior)
   # Exercise the actual controller/emitter and physical guard composition
   # against a synthetic policy topology populated with REAL Linux holder IDs
   # and PIDs. The busybox fixture intentionally does not mount production
   # volumes or use production TLS; only material/socket policy is synthetic.
   # Every process incarnation is independently read from actual /proc.
   import physical_topology as physical
   import physical_claim as claim
   from test_physical_topology import setup_application
   from topology_cycle_guard import TopologyCycleGuard
   from unittest.mock import patch,Mock
   import types,importlib.util,hashlib
   spec=importlib.util.spec_from_file_location('coherent_ci_historical_emitter',pathlib.Path(__file__).with_name('test_fixtures')/'deployed_witness_emission_19s.py')
   witness=importlib.util.module_from_spec(spec);spec.loader.exec_module(witness)
   fixture,receipt,projected=setup_application('active')
   before={role:v['id'] for role,v in fixture['roles'].items()}
   actual={role:good['containers'][i] for i,role in enumerate(roles)}
   changes={old:actual[role]['Id'] for role,old in before.items()}
   for role,v in fixture['roles'].items():v['id']=changes[before[role]]
   for row in projected['containers']:
    role=next(k for k,v in before.items() if v==row['Id']);row['Id']=actual[role]['Id']
    row['State'].update({k:actual[role]['State'][k] for k in ('Pid','StartedAt','FinishedAt')})
    mode=row['HostConfig']['NetworkMode']
    if mode.startswith('container:'):row['HostConfig']['NetworkMode']='container:'+changes[mode[10:]]
   for netrow in projected['networks']:netrow['Containers']={changes[cid]:v for cid,v in netrow['Containers'].items()}
   receipt['claim'].update(topology_sha256=physical.digest(fixture),writer_container_id=fixture['roles']['writer']['id'],peer_container_id=fixture['roles']['peer']['id'])
   receipt['sha256']=hashlib.sha256(claim._canonical(receipt['claim'])).hexdigest()
   guard=TopologyCycleGuard(lambda **kw:physical.verify_local_preflight(fixture,'active',**kw))
   marker=Mock();marker.lstat.return_value=types.SimpleNamespace(st_mode=0o100444,st_uid=0,st_nlink=1);marker.resolve.return_value=marker;marker.read_bytes.return_value=b'ODISSEU_APP_BRIDGE_V1\n'
   pp=Mock();pp.__truediv__=Mock(return_value=marker)
   frames=[];revoked=[];nc=[]
   def source(pins):return {'status':'SOURCE_FENCED_AND_IMPORT_PARITY_VERIFIED_NO_AUTHORITY','source_fence_sha256':pins['source-fence-sha256'],'import_proof_sha256':pins['import-proof-sha256']}
   def native(pins,prior):
    nc.append(True);return {**{k:pins[k] for k in ('pokemon-db-id','platform-db-id')},'pokemon-db-basis':100+len(nc),'platform-db-basis':200+len(nc)}
   emitter=witness.build_emitter(receipt,lambda _:b'x'*64,source,guard.observe,native,frames.append,lambda:revoked.append(True),wall=lambda:1000)
   pid0=copy.deepcopy(projected);next(c for c in pid0['containers'] if c['Id']==ids[0])['State']['Pid']=0
   def cycle(rows):
    guard.begin()
    with patch.object(physical,'collect_local_inventory',side_effect=rows) as collect:ok=emitter();guard.finish(ok);return ok,collect.call_count
   with patch.object(physical,'read_root_claim',return_value=receipt),patch('mtls_material.verify_material',return_value=fixture['transport_material_sha256']),patch('mtls_material.verify_kernel',return_value=True),patch.object(physical,'Path',return_value=pp):
    flipped=copy.deepcopy(projected);flipped['networks'].reverse();flipped['volumes'].reverse();flipped['containers'].reverse()
    for row in flipped['containers']:row['Mounts'].reverse()
    self.assertEqual(cycle([projected,flipped,projected,flipped]),(True,4))
    self.assertEqual(cycle([pid0,projected,projected,projected,projected]),(True,5))
    self.assertEqual(len(frames),2);self.assertFalse(revoked)
    self.assertEqual(cycle([pid0,pid0]),(False,2));self.assertEqual(len(frames),2);self.assertEqual(revoked,[True])
   print('ACTUAL_LINUX_KERNEL_CONTROLLER_PID0_WITNESS_PAIR_PASS')
   wrong=copy.deepcopy(bad);wrong['networks'][0]['Containers'][ids[0]]['EndpointID']='f'*64
   self.assertFalse(co.eligible(wrong,plan,prior))
   docker('kill','--signal=STOP',ids[0])
   deadline=time.monotonic()+5;pid=prior['mapping']['node'][1]
   while pathlib.Path('/proc',str(pid),'stat').read_bytes().rsplit(b')',1)[1].split()[0]!=b'T':
    self.assertLess(time.monotonic(),deadline);time.sleep(.05)
   self.assertFalse(co.eligible(bad,plan,prior));self.assertFalse(co.eligible(pidzero,plan,prior))
   docker('kill','--signal=CONT',ids[0])
   deadline=time.monotonic()+5
   while pathlib.Path('/proc',str(pid),'stat').read_bytes().rsplit(b')',1)[1].split()[0]==b'T':
    self.assertLess(time.monotonic(),deadline);time.sleep(.05)
   docker('stop','--time','1',ids[0]);self.assertFalse(co.eligible(bad,plan,prior))
   docker('start',ids[0]);self.assertFalse(co.eligible(bad,plan,prior))
   with self.assertRaises(KernelContinuityRefused):
    co.capture(bad,plan)
   print('ACTUAL_DOCKER_EIGHT_KERNEL_INCARNATIONS_AND_RESTART_REFUSAL_PASS')
  finally:
   for cid in ids:subprocess.run(['/usr/bin/docker','rm','-f',cid],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
   for net in nets:subprocess.run(['/usr/bin/docker','network','rm',net],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
   for vol in vols:subprocess.run(['/usr/bin/docker','volume','rm',vol],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
