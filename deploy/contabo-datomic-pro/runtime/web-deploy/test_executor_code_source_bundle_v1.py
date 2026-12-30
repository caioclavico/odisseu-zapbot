import unittest
from unittest.mock import patch
from plan_contract import canonical,sha,Refused,decode
import executor_code_entry_v1 as v
class Scope(unittest.TestCase):
 def test_exact_scope_and_unchanged_parity(self):
    oldn={n:sha(n.encode()) for n in v.NORMAL_CHANGE|{'topology_guard_wiring.py','untouched.py'}}
    oldi={**oldn,**{n:sha(n.encode()) for n in v.INDEPENDENT_CHANGE}}
    normal=canonical({'protocol':'odisseu-root-code-v2','files':oldn});ind=canonical({'protocol':'odisseu-independent-recovery-code-v1','files':oldi})
    called=[]
    def source(_api,_source,path):
        called.append(path);n=path.rsplit('/',1)[-1]
        return ('reviewed '+n if n in v.NORMAL_CHANGE|v.INDEPENDENT_CHANGE|v.ADD else n).encode()
    from types import SimpleNamespace
    h=SimpleNamespace(github=lambda:object())
    with patch.object(v,'tree_at',return_value='a'*40),patch.object(v,'get_source',side_effect=source):
        tree,nn,nm,ni,im,wf=v.source_bundle(h,'b'*40,normal,ind)
    self.assertEqual(set(nn),set(oldn)|v.ADD);self.assertEqual(set(ni),set(oldi)|v.ADD);self.assertEqual(decode(nm)['files']['untouched.py'],oldn['untouched.py']);self.assertIn('deploy/contabo-datomic-pro/runtime/topology_guard_wiring.py',called)
    def drift(api,source_sha,path):
        return b'unauthorized' if path.endswith('/untouched.py') else source(api,source_sha,path)
    with patch.object(v,'tree_at',return_value='a'*40),patch.object(v,'get_source',side_effect=drift):
        with self.assertRaisesRegex(Refused,'unchanged-source'):v.source_bundle(h,'b'*40,normal,ind)
