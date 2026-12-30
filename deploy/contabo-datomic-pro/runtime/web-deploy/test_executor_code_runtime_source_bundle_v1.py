from types import SimpleNamespace
from unittest.mock import patch
import unittest
from plan_contract import canonical,decode,sha,Refused
import executor_code_runtime_entry_v1 as e
class Closure(unittest.TestCase):
 def test_new_scope_explicit_and_old_drift_fails(self):
  old={n:sha(('old-'+n).encode()) for n in e.NORMAL_CHANGE|{'unchanged.py'}}
  oldi={**old,**{n:sha(('old-'+n).encode()) for n in e.INDEPENDENT_CHANGE|{'independent_unchanged.py'}}}
  self.assertFalse(e.ADD&set(oldi));h=SimpleNamespace(github=lambda:object())
  def source(api,commit,path):
   n=path.rsplit('/',1)[-1];return (('new-' if n in e.NORMAL_CHANGE|e.INDEPENDENT_CHANGE|e.ADD else 'old-')+n).encode()
  with patch.object(e,'tree_at',return_value='a'*40),patch.object(e,'get_source',side_effect=source):
   _,normal,nm,ind,im,_=e.source_bundle(h,'b'*40,canonical({'files':old}),canonical({'files':oldi}))
   self.assertTrue(e.ADD<=set(normal)<=set(ind));self.assertFalse(e.INDEPENDENT_CHANGE&set(normal));self.assertEqual(decode(im)['files']['independent_unchanged.py'],oldi['independent_unchanged.py'])
  for bad in ('unchanged.py','independent_unchanged.py'):
   with patch.object(e,'tree_at',return_value='a'*40),patch.object(e,'get_source',side_effect=lambda a,c,p:b'wrong' if p.endswith('/'+bad) else source(a,c,p)),self.assertRaises(Refused):e.source_bundle(h,'b'*40,canonical({'files':old}),canonical({'files':oldi}))
