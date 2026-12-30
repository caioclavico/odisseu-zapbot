import unittest
from types import SimpleNamespace
from unittest.mock import patch
from plan_contract import canonical,decode,sha,Refused
import runtime_incident_entry_v1 as e
class SourceBundle(unittest.TestCase):
 def test_independent_only_change_explicit_and_unknown_drift_refused(self):
    old={k:sha(('old-'+k).encode()) for k in e.CHANGE|{'unchanged.py'}};ind={**old,**{k:sha(('old-'+k).encode()) for k in e.INDEPENDENT_CHANGE|{'independent_unchanged.py'}}};self.assertFalse(e.INDEPENDENT_CHANGE&set(old))
    om=canonical({'files':old});im=canonical({'files':ind});h=SimpleNamespace(github=lambda:object())
    def source(api,commit,path):
        n=path.rsplit('/',1)[-1];return (('new-' if n in e.CHANGE|e.INDEPENDENT_CHANGE|e.ADD else 'old-')+n).encode()
    with patch.object(e,'tree_at',return_value='a'*40),patch.object(e,'get_source',side_effect=source):
        tree,normal,nm,indep,ni,ev,wf=e.source_bundle(h,'b'*40,om,im);self.assertEqual(tree,'a'*40);self.assertNotIn('independent_recovery_entry_v1.py',normal);self.assertNotEqual(decode(ni)['files']['independent_recovery_entry_v1.py'],ind['independent_recovery_entry_v1.py'])
    for broken in ('unchanged.py','independent_unchanged.py'):
        def drift(api,commit,path):return b'wrong' if path.endswith('/'+broken) else source(api,commit,path)
        with patch.object(e,'tree_at',return_value='a'*40),patch.object(e,'get_source',side_effect=drift),self.assertRaises(Refused):e.source_bundle(h,'b'*40,om,im)
