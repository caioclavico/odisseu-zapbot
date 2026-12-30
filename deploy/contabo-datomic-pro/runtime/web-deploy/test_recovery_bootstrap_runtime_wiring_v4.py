"""Exercise the actual bootstrap manifest construction for the reviewed drain wiring."""
import ast,pathlib,unittest
from unittest.mock import patch
from plan_contract import canonical,decode,sha,Refused
import recovery_bootstrap_entry_v4 as b

class BootstrapRuntimeWiring(unittest.TestCase):
 def test_exact_old_runtime_pin_upgrade_and_manifest_closure(self):
    self.assertEqual(b.NODE_RUNTIME_PRE416_SHA,'1a5d401497a17969bcb52fbd55a953271a8970aaf791c09083d3729c9f5c1be6')
    runtime=pathlib.Path(b.__file__).with_name('node_runtime_v2.py').read_bytes()
    self.assertEqual(sha(runtime),b.NODE_RUNTIME_REVIEWED_SHA)
    self.assertIn('node_runtime_v2.py',b.CHANGE)
    tree=ast.parse(runtime)
    calls=[n for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name)]
    drain=next(n for n in calls if n.func.id=='drain_verified')
    kw={k.arg:ast.unparse(k.value) for k in drain.keywords}
    self.assertEqual(kw['bind_controller'],'ops.bind_controller')
    self.assertEqual(kw['revocation_service'],'ops.revocation_service')
    self.assertTrue(any(n.func.id=='drain_refusal' for n in calls))
    self.assertIn(b'drain-refusal.json',runtime)
    old={name:'a'*64 for name in b.CHANGE}
    old['node_runtime_v2.py']=b.NODE_RUNTIME_PRE416_SHA
    old['sealed_executor.py']=sha(b'unchanged')
    class Host:
        def github(self):return object()
    def get(api,source,path,*args):
        return runtime if path==b.PATH+'node_runtime_v2.py' else b'fixture-reviewed-source'
    def run(files):
        with patch.object(b,'tree_at',return_value='b'*40),patch.object(b,'get_source',side_effect=get),patch.object(b,'read',return_value=b'unchanged'):
            return b.sources(Host(),'c'*40,canonical({'protocol':'odisseu-root-code-v2','files':files}))
    _,normal,nm,independent,im,*_=run(old)
    for code,manifest in ((normal,nm),(independent,im)):
        self.assertEqual(code['node_runtime_v2.py'],runtime)
        self.assertEqual(decode(manifest)['files']['node_runtime_v2.py'],b.NODE_RUNTIME_REVIEWED_SHA)
        self.assertEqual(decode(manifest)['files']['sealed_executor.py'],old['sealed_executor.py'])
        for helper in ('cold_bootstrap_evidence_v4.py','cold_bootstrap_host_v4.py','recovery_bootstrap_cold_v4.py','recovery_bootstrap_cold_activation_v4.py','recovery_bootstrap_cold_entry_v4.py','recovery_bootstrap_cold_phase_v4.py'):
            self.assertIn(helper,code);self.assertEqual(decode(manifest)['files'][helper],sha(code[helper]))
    self.assertEqual(old['node_runtime_v2.py'],b.NODE_RUNTIME_PRE416_SHA)
    run({**old,'node_runtime_v2.py':b.NODE_RUNTIME_REVIEWED_SHA})
    with self.assertRaisesRegex(Refused,'bootstrap-node-runtime-old-pin'):
        run({**old,'node_runtime_v2.py':'f'*64})
    with patch.object(b,'tree_at',return_value='b'*40),patch.object(b,'get_source',return_value=b'altered'):
        with self.assertRaisesRegex(Refused,'bootstrap-node-runtime-reviewed-pin'):
            b.sources(Host(),'c'*40,canonical({'protocol':'odisseu-root-code-v2','files':old}))
