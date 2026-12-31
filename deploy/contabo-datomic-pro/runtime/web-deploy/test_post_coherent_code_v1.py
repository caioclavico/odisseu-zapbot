"""Exact post-repair code-only transition, no runtime or GitHub network."""
import unittest,pathlib
from unittest.mock import patch
import executor_code_entry_v1 as v
from plan_contract import canonical,decode,sha,Refused
class PostCoherentCode(unittest.TestCase):
 def setUp(self):
  self.src=pathlib.Path(v.__file__).parent
  self.files={n:((self.src/'test_fixtures'/'post-coherent-429-normal'/n) if (self.src/'test_fixtures'/'post-coherent-429-normal'/n).is_file() else self.src/n).read_bytes() for n in v.POST_COHERENT_OLD}
  self.files.update({'coherent_frozen_repair_entry_v1.py':b'exact historical repair', 'other.py':b'unchanged', 'independent_recovery_entry_v1.py':b'independent only'})
  self.old={**v.POST_COHERENT_OLD,'coherent_frozen_repair_entry_v1.py':sha(self.files['coherent_frozen_repair_entry_v1.py']),'other.py':sha(self.files['other.py'])}
  self.ind={**self.old,'independent_recovery_entry_v1.py':sha(self.files['independent_recovery_entry_v1.py'])}
  self.h=type('Host',(),{'github':lambda self:None})()
 def build(self):
  with patch.object(v,'tree_at',return_value='2'*40),patch.object(v,'get_source',side_effect=lambda api,source,path: b'workflow' if path==v.WORKFLOW else self.files[pathlib.Path(path).name]):
   return v.source_bundle(self.h,'1'*40,canonical({'files':self.old}),canonical({'files':self.ind}))
 def test_exact_post_repair_code_scope(self):
  tree,n,nm,i,im,w=self.build()
  self.assertEqual(tree,'2'*40);self.assertEqual(set(n),set(self.old));self.assertEqual(set(i),set(self.ind));self.assertEqual(w,b'workflow')
  self.assertEqual({k for k,d in decode(nm)['files'].items() if self.old[k]!=d},set(v.POST_COHERENT_OLD))
  self.assertEqual({k:decode(im)['files'][k] for k in v.POST_COHERENT_NEW},v.POST_COHERENT_NEW)
 def test_unchanged_drift_missing_fix_or_unknown_old_refuses(self):
  self.files['other.py']=b'foreign'
  with self.assertRaises(Refused):self.build()
  self.files['other.py']=b'unchanged';self.files['claim_promotion_v2.py']=b'arbitrary replacement'
  with self.assertRaises(Refused):self.build()
  self.files['claim_promotion_v2.py']=(self.src/'test_fixtures'/'post-coherent-429-normal'/'claim_promotion_v2.py').read_bytes();self.old['root_service_v2.py']='d'*64;self.ind['root_service_v2.py']='d'*64
  with self.assertRaises(Refused):self.build()
