import unittest,copy,time,types,base64,importlib.util,pathlib
from unittest.mock import patch,Mock
import physical_topology as t
import coherent_topology_observation as co
from test_physical_topology import setup_application,hx
from topology_cycle_guard import TopologyCycleGuard
class Preflight(unittest.TestCase):
 def setUp(self):
  self.plan,self.receipt,self.good=setup_application('active');self.bad=copy.deepcopy(self.good)
  self.cid=self.plan['roles']['node']['id']
  next(c for c in self.bad['containers'] if c['Id']==self.cid)['State'].update(Running=False,Status='exited',Pid=0)
  self.kernel=lambda m:{r:(pid,'exact-birth') for r,(cid,pid) in m.items()}
  marker=Mock();marker.lstat.return_value=types.SimpleNamespace(st_mode=0o100444,st_uid=0,st_nlink=1)
  marker.resolve.return_value=marker;marker.read_bytes.return_value=b'ODISSEU_APP_BRIDGE_V1\n'
  pp=Mock();pp.__truediv__=Mock(return_value=marker)
  for p in (patch.object(t,'read_root_claim',return_value=self.receipt),patch('mtls_material.verify_material',return_value=self.plan['transport_material_sha256']),patch('mtls_material.verify_kernel',return_value=True),patch.object(t,'Path',return_value=pp),patch.object(co,'capture',side_effect=lambda s,p:self.capture(s,p,self.kernel)),patch.object(co,'eligible',side_effect=lambda s,p,pr:self.eligible(s,p,pr,self.kernel))):
   p.start();self.addCleanup(p.stop)
 def capture(self,*a):return ORIGINAL_CAPTURE(*a)
 def eligible(self,*a):return ORIGINAL_ELIGIBLE(*a)
 def guard(self):
  return TopologyCycleGuard(lambda **kw:t.verify_local_preflight(self.plan,'active',**kw))
 def seed(self,g):
  with patch.object(t,'collect_local_inventory',side_effect=[self.good]*4):
   g.begin();g.observe();g.observe();g.finish(True)
 def test_two_fresh_complete_observations_after_proven_disagreement(self):
  g=self.guard();self.seed(g)
  with patch.object(t,'collect_local_inventory',side_effect=[self.bad,self.good,self.good,self.good,self.good]) as collect:
   g.begin();g.observe();g.observe();g.finish(True);self.assertEqual(collect.call_count,5)
 def test_persistent_and_process_drift_refused(self):
  for mode in ('persistent','drift','foreign','wrong-endpoint','no-baseline'):
   g=self.guard()
   if mode!='no-baseline':self.seed(g)
   self.kernel=(lambda m:{}) if mode=='drift' else (lambda m:{r:(pid,'exact-birth') for r,(cid,pid) in m.items()})
   bad=copy.deepcopy(self.bad)
   if mode=='foreign':bad['networks'][-1]['Containers'][hx('9')]={'EndpointID':hx('f')}
   if mode=='wrong-endpoint':bad['networks'][-1]['Containers'][self.cid]['EndpointID']=hx('f')
   with patch.object(t,'collect_local_inventory',side_effect=[bad,bad,self.good]) as collect:
    g.begin()
    with self.assertRaises(t.TopologyRefused):g.observe()
    self.assertEqual(collect.call_count,2 if mode=='persistent' else 1)
 def test_running_zero_pid_discard_only(self):
  bad=copy.deepcopy(self.good)
  next(c for c in bad['containers'] if c['Id']==self.cid)['State']['Pid']=0
  g=self.guard();self.seed(g)
  with patch.object(t,'collect_local_inventory',side_effect=[bad,self.good,self.good,self.good,self.good]) as collect:
   g.begin();g.observe();g.observe();g.finish(True);self.assertEqual(collect.call_count,5)
  for mode in ('persistent','kernel-stop','timestamp','unknown','real-stop','nonint','deadline'):
   self.kernel=lambda m:{r:(pid,'exact-birth') for r,(cid,pid) in m.items()}
   g=self.guard();self.seed(g)
   x=copy.deepcopy(bad)
   n=next(c for c in x['containers'] if c['Id']==self.cid)
   self.kernel=(lambda m:{}) if mode=='kernel-stop' else (lambda m:{r:(pid,'exact-birth') for r,(cid,pid) in m.items()})
   if mode=='timestamp':n['State']['FinishedAt']='2026-12-30T20:57:00Z'
   if mode=='nonint':n['State']['Pid']='0'
   if mode=='unknown':x['networks'][-1]['Containers'][hx('9')]={'EndpointID':hx('f')}
   if mode=='real-stop':
    n['State'].update(Running=False,Status='exited')
    for net in x['networks']:net['Containers'].pop(self.cid,None)
   with patch.object(t,'collect_local_inventory',side_effect=[x,x,self.good]) as collect:
    g.begin()
    if mode=='deadline':g.resampled=True
    with self.assertRaises(t.TopologyRefused):g.observe()
    self.assertEqual(collect.call_count,2 if mode=='persistent' else 1)
 def test_actual_pinned_emitter_pid_disagreement_does_not_publish_partial(self):
  from physical_claim import witness_pins
  spec=importlib.util.spec_from_file_location('coherent_historical_emitter',pathlib.Path(__file__).with_name('test_fixtures')/'deployed_witness_emission_19s.py')
  w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
  g=self.guard();frames=[];revoked=[];native_count=[];sources=[]
  def source(pins):
   sources.append(True)
   return {'status':'SOURCE_FENCED_AND_IMPORT_PARITY_VERIFIED_NO_AUTHORITY','source_fence_sha256':pins['source-fence-sha256'],'import_proof_sha256':pins['import-proof-sha256']}
  def native(pins,prior):
   native_count.append(True);n=len(native_count)
   return {**{k:pins[k] for k in ('pokemon-db-id','platform-db-id')},'pokemon-db-basis':100+n,'platform-db-basis':200+n}
  emit=w.build_emitter(self.receipt,lambda _:b'x'*64,source,g.observe,native,frames.append,lambda:revoked.append(True),wall=lambda:1000)
  def cycle(rows):
   g.begin()
   with patch.object(t,'collect_local_inventory',side_effect=rows) as collect:
    ok=emit();g.finish(ok);return ok,collect.call_count
  self.assertEqual(cycle([self.good]*4),(True,4))
  bad=copy.deepcopy(self.good);next(c for c in bad['containers'] if c['Id']==self.cid)['State']['Pid']=0
  self.assertEqual(cycle([bad,self.good,self.good,self.good,self.good]),(True,5))
  self.assertEqual(len(frames),2);self.assertFalse(revoked)
  self.assertIn(b'issued-at-ms=1000\nexpires-at-ms=20000\n',base64.b64decode(frames[-1].split(b'"')[1]))
  self.assertEqual(cycle([bad,bad]),(False,2));self.assertEqual(len(frames),2);self.assertEqual(revoked,[True])
ORIGINAL_CAPTURE=co.capture
ORIGINAL_ELIGIBLE=co.eligible
