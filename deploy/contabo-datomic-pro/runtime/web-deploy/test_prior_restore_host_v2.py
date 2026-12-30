import unittest
from unittest.mock import Mock,patch
from prior_restore_host_v2 import require_idle,TIMERS,SERVICES,read
from plan_contract import Refused
from pathlib import Path
class PhysicalAdapterTest(unittest.TestCase):
 def test_requires_all_v2_units_idle_not_bot(self):
    h=Mock()
    exact=set(TIMERS+SERVICES)
    h.call.side_effect=lambda a: (b'ActiveState=inactive\nSubState=dead\nMainPID=0\n' if a[2] in exact else b'')
    self.assertTrue(require_idle(h));self.assertEqual({c.args[0][2] for c in h.call.call_args_list},exact)
    h.call.side_effect=lambda a: (b'ActiveState=active\nSubState=running\nMainPID=123\n' if a[2]==TIMERS[0] else b'ActiveState=inactive\nSubState=dead\nMainPID=0\n')
    with self.assertRaises(Refused):require_idle(h)
 def test_failed_dead_executor_accepted_only_zero_pid(self):
    h=Mock();h.call.side_effect=lambda a: b'ActiveState=inactive\nSubState=dead\nMainPID=0\n' if a[2] in TIMERS else b'ActiveState=failed\nSubState=failed\nMainPID=0\n'
    self.assertTrue(require_idle(h))
    h.call.side_effect=lambda a: b'ActiveState=inactive\nSubState=dead\nMainPID=0\n' if a[2] in TIMERS else b'ActiveState=failed\nSubState=failed\nMainPID=7\n'
    with self.assertRaises(Refused):require_idle(h)
 def test_no_symlink_redirect(self):
    p=Path('/synthetic/root/file')
    with patch.object(Path,'resolve',return_value=Path('/different/path')),patch('prior_restore_host_v2.read_exact') as fn:
      with self.assertRaises(Refused):read(p)
      fn.assert_not_called()
