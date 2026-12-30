import unittest,pathlib
from systemd_executor_guard_v1 import static_unit
from plan_contract import Refused
class StaticGuard(unittest.TestCase):
 def test_omitted_show_fields_require_typed_dbus_evidence(self):
    n='odisseu-synthetic.service';f=pathlib.Path('/etc/systemd/system')/n
    def run(args):
        if args[1]=='show':return ('LoadState=loaded\nFragmentPath='+str(f)+'\nActiveState=inactive\nSubState=dead\nMainPID=0\nExecStart={ argv[]=/usr/bin/false ; }\n').encode()
        if args[1]=='call':return b'o "/org/freedesktop/systemd1/unit/odisseu_2dsynthetic_2eservice"\n'
        return {'DropInPaths':b'as 0','ExecStartPre':b'a(sasbttttuii) 0','ExecStartPost':b'a(sasbttttuii) 0','User':b's "root"'}[args[-1]]
    self.assertEqual(static_unit(n,f,runner=run)['ExecStartPre'],'')
    def extra(args):return b'a(sasbttttuii) 1' if args[-1]=='ExecStartPre' else run(args)
    with self.assertRaisesRegex(Refused,'executor-service-extra-command'):static_unit(n,f,runner=extra)
    def drop(args):return b'as 1 "synthetic"' if args[-1]=='DropInPaths' else run(args)
    with self.assertRaisesRegex(Refused,'executor-unit-drop-ins'):static_unit(n,f,runner=drop)
