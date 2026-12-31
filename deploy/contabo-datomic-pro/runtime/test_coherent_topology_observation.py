import unittest,copy
from test_physical_topology import setup_application,hx
import coherent_topology_observation as c
class Coherence(unittest.TestCase):
 def test_exact_proven_incarnation_only(self):
  plan,_,good=setup_application('active')
  k=lambda mapping:{r:(pid,'birth-tick','net-mnt','same-cgroup','same-mount') for r,(cid,pid) in mapping.items()}
  prior=c.capture(good,plan,k)
  bad=copy.deepcopy(good);node=next(x for x in bad['containers'] if x['Id']==plan['roles']['node']['id'])
  node['State'].update(Running=False,Status='exited',Pid=0)
  self.assertEqual(c.eligible(bad,plan,prior,k),('node',))
  pidzero=copy.deepcopy(good);next(x for x in pidzero['containers'] if x['Id']==node['Id'])['State']['Pid']=0
  self.assertEqual(c.eligible(pidzero,plan,prior,k),('node',))
  self.assertFalse(c.eligible(pidzero,plan,prior,lambda m:{}))
  self.assertFalse(c.eligible(bad,plan,prior,lambda m:{}))
  for mutate in (
    lambda x:x['State'].update(OOMKilled=True),
    lambda x:x['State'].update(Pid=99999),
    lambda x:x['State'].update(FinishedAt='2026-12-30T20:57:00Z'),
    lambda x:x.update(Image='sha256:'+hx('f')),
    lambda x:x.update(RestartCount=1)):
   x=copy.deepcopy(bad);mutate(next(row for row in x['containers'] if row['Id']==node['Id']))
   self.assertFalse(c.eligible(x,plan,prior,k))
  for mode in ('foreign','wrong-endpoint','wrong-network'):
   x=copy.deepcopy(bad);n=x['networks'][-1]
   if mode=='foreign':n['Containers'][hx('9')]={'EndpointID':hx('f')}
   elif mode=='wrong-endpoint':n['Containers'][node['Id']]['EndpointID']=hx('f')
   else:n['Containers'][plan['roles']['postgres']['id']]={'EndpointID':hx('f')}
   self.assertFalse(c.eligible(x,plan,prior,k))
