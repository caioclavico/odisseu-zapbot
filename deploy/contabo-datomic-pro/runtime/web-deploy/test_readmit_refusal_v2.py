import unittest
from plan_contract import Refused
from root_node_controls_v2 import readmit_refusal
class ReadmitDiagnostic(unittest.TestCase):
 def test_exact_static_code_and_no_untrusted_message(self):
  for exc,reason in ((Refused('not-canonical'),'not-canonical'),(Refused('promotion-claim-drift'),'promotion-claim-drift'),(Refused('sensitive-value-not-reviewed'),None),(RuntimeError('sensitive-value-not-reviewed'),None)):
   try:raise exc
   except Exception as e:
    r=readmit_refusal(e)
    self.assertEqual(r['reason'],reason);self.assertFalse(r['releaseAuthority']);self.assertEqual(r['status'],'ROOT_READMISSION_REFUSED_DIAGNOSTIC_NO_AUTHORITY')
    self.assertNotIn('sensitive-value-not-reviewed',str(r))
