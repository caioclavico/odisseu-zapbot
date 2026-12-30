import os,pathlib,tempfile,unittest,sys,subprocess
from transport_v2 import *
from stage_service_v2 import stage,CODE,UNITS,SETUP
from test_lifecycle_v2 import SIGN,H,R,envelope as signed
from candidate_pipeline_v2 import PROTOCOL as PIPE
from candidate_builder import exclusive
from plan_contract import Refused
class Key:
 def sign(self,raw):return SIGN(raw)
class TransportTest(unittest.TestCase):
 def test_route_bound_machine_and_opaque_artifact(self):
  with tempfile.TemporaryDirectory() as td:
   d=pathlib.Path(td).resolve();inbox=d/'in';inbox.mkdir(mode=0o700)
   out=d/'out';out.mkdir(mode=0o755);blob=b'fake synthetic artifact';ticket='a'*48
   raw=signed(PIPE,{'protocol':PIPE,'ticket':ticket,'action':'prepare','sourceSha':R('a'),'version':'v0.24.5',
       'artifactSha256':sha(blob),'artifactSize':len(blob),'issuedAt':999,'expiresAt':1060}).decode()
   calls=[]
   def http(route,body,token):
    calls.append(route);e=decode(body,MAX)
    actual=base64.urlsafe_b64decode(e['signature']+'==')
    self.assertEqual(actual,SIGN('\n'.join((PROTOCOL,'POST '+PREFIX+route,str(e['at']),e['nonce'],e['data'],'')).encode()))
    if route=='release/abandon-poll':return 200,{'state':'abandon-poll','envelope':None}
    if route=='prepare/poll':return 200,{'state':'prepare-poll','job':{'ticket':ticket,'envelope':raw}}
    if route=='prepare/artifact':return 200,blob
    if route=='proofs/poll':return 200,{'state':'proof-poll','envelope':None}
    if route=='release/poll':return 200,{'state':'sealed-poll','envelope':None}
    raise AssertionError(route)
   cycle(Key(),'x'*43,H('7'),out,inbox,clock=lambda:1000,http=http,owner_uid=os.getuid(),root_uid=os.getuid())
   self.assertEqual((inbox/'prepare-artifact.zip').read_bytes(),blob)
   self.assertEqual((inbox/'prepare-ticket.json').read_bytes(),raw.encode())
   self.assertEqual(calls,['release/abandon-poll','prepare/poll','prepare/artifact','proofs/poll','release/poll'])
 def test_inert_bundle_requires_exact_pins(self):
  with tempfile.TemporaryDirectory() as td:
   d=pathlib.Path(td).resolve();s=d/'src';s.mkdir(mode=0o700)
   pins={n:exclusive(s/n,b'fixture source') for n in CODE+UNITS+SETUP}
   r=stage(s,d/'staged',pins,os.getuid())
   self.assertFalse(r['installed']);self.assertFalse(r['releaseAuthority'])
   self.assertTrue((d/'staged'/'code'/'manifest.json').exists())
   with self.assertRaises(Refused):stage(s,d/'bad',{**pins,'entry_v2.py':H('0')},os.getuid())
   self.assertFalse((d/'bad').exists())
 def test_staged_executables_import_without_checkout(self):
  with tempfile.TemporaryDirectory() as td:
   d=pathlib.Path(td).resolve();source=pathlib.Path(__file__).resolve().parent
   pins={n:sha((source/n).read_bytes()) for n in CODE+UNITS+SETUP}
   stage(source,d/'staged',pins,os.getuid())
   staged=d/'staged'/'code'
   self.assertTrue((staged/'pack_node_successor_v2.py').is_file())
   # No PYTHONPATH, repository cwd or installed fallback modules.
   modules=[n.removesuffix('.py') for n in CODE]
   program='import sys,importlib,pathlib; sys.path.insert(0,sys.argv[1]); root=pathlib.Path(sys.argv[1]); mods=[importlib.import_module(n) for n in sys.argv[2:]]; assert all(pathlib.Path(m.__file__).parent==root for m in mods)'
   subprocess.run([sys.executable,'-I','-B','-c',program,str(staged),*modules],cwd=d,check=True)
if __name__=='__main__':unittest.main()
