"""Actual normal executor manifest closure, without independent/runtime imports.

The original public manifest and receipt module are exact byte fixtures
reconstructed from the reviewed source package and matched to live SHA.
Only the signed normal-module names are copied into a fresh isolated process.
"""
import pathlib,sys,subprocess,tempfile,unittest,os
from plan_contract import sha,canonical,decode,require
from executor_code_entry_v1 import POST_COHERENT_OLD,POST_COHERENT_NEW
HERE=pathlib.Path(__file__).resolve().parent
OLD_MANIFEST='13d1afcff93e03bd262ab22dc5883f506671de9782e0eb350e70f6cbc0722d3f'
OLD_MODULE='coherent_frozen_repair_v1.py'
def materialize(folder,old=False):
    d=pathlib.Path(folder);raw=(HERE/'test_fixtures'/'coherent-repair-installed-normal-manifest.json').read_bytes()
    require(sha(raw)==OLD_MANIFEST,'normal-fixture-live-manifest');m=decode(raw)['files']
    require(len(m)==100 and 'independent_recovery_restore_v1.py' not in m and POST_COHERENT_OLD.keys()<=m.keys(),'normal-fixture-exact-scope')
    observed={}
    for n,h in m.items():
        file=HERE.parent/n if n=='topology_guard_wiring.py' else HERE/n
        historical=HERE/'test_fixtures'/'post-coherent-429-normal'/n
        # Keep the exact independently validated #429 compatibility fixture;
        # altered files in later protocols must not redefine that old delta.
        b=historical.read_bytes() if historical.is_file() else file.read_bytes();observed[n]=sha(b);(d/n).write_bytes(b)
    require({n for n,h in observed.items() if h!=m[n]}==POST_COHERENT_OLD.keys() and all(m[n]==h for n,h in POST_COHERENT_OLD.items()) and all(observed[n]==h for n,h in POST_COHERENT_NEW.items()),'normal-fixture-reviewed-delta')
    if old:
        b=(HERE/'test_fixtures'/'coherent-repair-old-receipt-module.py').read_bytes()
        require(sha(b)==m[OLD_MODULE],'normal-fixture-old-receipt-byte-pin')
        (d/OLD_MODULE).write_bytes(b)
    return d
def child(folder,script,*args):
    return subprocess.run([sys.executable,'-I','-B','-c',script,str(folder),*map(str,args)],cwd=folder,capture_output=True,text=True,timeout=30)
class NormalClosure(unittest.TestCase):
 def test_exact_normal_only_old_failure_and_new_pure_import(self):
    code="""import sys,pathlib
d=pathlib.Path(sys.argv[1]);sys.path.insert(0,str(d))
import coherent_frozen_repair_transition_v1
import coherent_frozen_repair_resume_guard_v1
from repeated_recovery_archive_v3 import parent_chain
assert 'independent_recovery_restore_v1' not in sys.modules and 'coherent_frozen_runtime_v2' not in sys.modules
assert pathlib.Path(coherent_frozen_repair_transition_v1.__file__).parent==d
print('NORMAL_ONLY_PURE_REPAIR_RECEIPT_IMPORT_PASS')
"""
    with tempfile.TemporaryDirectory() as d:
        f=materialize(d,old=True);r=child(f,code)
        self.assertNotEqual(r.returncode,0);self.assertIn("No module named 'independent_recovery_restore_v1'",r.stderr)
        materialize(d);r=child(f,code)
        self.assertEqual(r.returncode,0,r.stderr);self.assertIn('NORMAL_ONLY_PURE_REPAIR_RECEIPT_IMPORT_PASS',r.stdout)
