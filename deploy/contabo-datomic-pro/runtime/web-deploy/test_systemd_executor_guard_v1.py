import unittest,pathlib
from systemd_executor_guard_v1 import static_unit
from plan_contract import Refused
class StaticGuard(unittest.TestCase):
 def test_omitted_show_fields_require_exact_single_loaded_fragment(self):
    n='odisseu-synthetic.service';f=pathlib.Path('/etc/systemd/system')/n;raw=b'[Service]\nUser=root\nExecStart=/usr/bin/false\n'
    def run(args):
        if args[1]=='show':return ('LoadState=loaded\nFragmentPath='+str(f)+'\nNeedDaemonReload=no\nActiveState=inactive\nSubState=dead\nMainPID=0\nExecStart={ argv[]=/usr/bin/false ; }\n').encode()
        return b'# '+str(f).encode()+b'\n'+raw
    self.assertEqual(static_unit(n,f,runner=run,reader=lambda p:raw)['ExecStartPre'],'')
    bad=raw+b'ExecStartPre=/usr/bin/true\n'
    def extra(args):return b'# '+str(f).encode()+b'\n'+bad if args[1]=='cat' else run(args)
    with self.assertRaisesRegex(Refused,'executor-service-extra-command'):static_unit(n,f,runner=extra,reader=lambda p:bad)
    def drop(args):return run(args)+b'\n# /run/systemd/system/synthetic.service.d/override.conf\n[Service]\nNice=10\n' if args[1]=='cat' else run(args)
    with self.assertRaisesRegex(Refused,'executor-unit-drop-ins'):static_unit(n,f,runner=drop,reader=lambda p:raw)
    def stale(args):return run(args).replace(b'NeedDaemonReload=no',b'NeedDaemonReload=yes')
    with self.assertRaisesRegex(Refused,'executor-unit-loaded'):static_unit(n,f,runner=stale,reader=lambda p:raw)
