"""Actual disposable Linux Docker/PID/cgroup/netns fixture; no production."""
import copy,json,os,pathlib,subprocess,unittest,uuid,time
import coherent_topology_observation as co
from holder_kernel_continuity import KernelContinuityRefused

@unittest.skipUnless(os.environ.get('ODISSEU_COHERENT_DOCKER_FIXTURE')=='1','explicit disposable Linux CI only')
class ActualDocker(unittest.TestCase):
 def test_real_eight_holder_kernel_continuity(self):
  self.assertEqual(os.uname().sysname,'Linux');self.assertEqual(os.geteuid(),0)
  self.assertEqual(os.environ.get('CI'),'true')
  tag='odisseu-coherence-'+uuid.uuid4().hex;ids=[];net=None
  def docker(*args):
   return subprocess.check_output(['/usr/bin/docker',*args],stderr=subprocess.STDOUT,timeout=45)
  def inspect(cid):return json.loads(docker('inspect',cid))[0]
  try:
   image=json.loads(docker('image','inspect','busybox:1.36.1'))[0]['Id']
   net=docker('network','create','--internal','--label','odisseu.test='+tag,tag).decode().strip()
   roles=('node','writer','writer-tunnel','peer','peer-tunnel','native-reader','postgres','transactor')
   for role in roles:
    cid=docker('run','-d','--name',tag+'-'+role,'--label','odisseu.test='+tag,'--network',net,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--user','1000:1000',image,'sleep','240').decode().strip()
    ids.append(cid)
   plan={'roles':{role:{'id':cid} for role,cid in zip(roles,ids)}}
   def sample():
    return {'host_id':tag,'host_boot_id':pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'docker_root':'/var/lib/docker','containers':[inspect(cid) for cid in ids],'networks':json.loads(docker('network','inspect',net)),'volumes':[]}
   good=sample();prior=co.capture(good,plan)
   self.assertEqual(len(prior['kernel']),8)
   # Real unchanged Docker and procfs state. Inject only contradictory
   # container State response to emulate inconsistent concurrent API views.
   bad=copy.deepcopy(good);bad['containers'][0]['State'].update(Running=False,Status='exited',Pid=0)
   self.assertEqual(co.eligible(bad,plan,prior),('node',))
   pidzero=copy.deepcopy(good);pidzero['containers'][0]['State']['Pid']=0
   self.assertEqual(co.eligible(pidzero,plan,prior),('node',))
   self.assertEqual(co.capture(sample(),plan),prior)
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
   if net:subprocess.run(['/usr/bin/docker','network','rm',net],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
