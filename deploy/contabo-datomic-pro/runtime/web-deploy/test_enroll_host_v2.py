import os,pathlib,tempfile,unittest,types,sys
from unittest.mock import patch
from enroll_host_v2 import precheck,CODE,UNITS,SETUP,SCANNER,HOST_CODE
from node_successor_v2 import REQUIRED
from test_node_successor_v2 import files,FIXTURE
from plan_contract import sha,Refused
from test_lifecycle_v2 import H,R,I
class PrecheckTest(unittest.TestCase):
 def test_public_baseline_report_only_and_mismatch_refusal(self):
  with tempfile.TemporaryDirectory() as td:
   d=pathlib.Path(td).resolve();previous=d/'previous';previous.mkdir()
   f=files('0.24.4')
   for k,b in f.items():
    p=previous/REQUIRED[k].removeprefix('/app/');p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
   fixture=d/'fixture.cjs';fixture.write_bytes(FIXTURE)
   review={'protocol':'odisseu-v2-host-enrollment-review','reviewedCode':{n:H('1') for n in CODE+UNITS+SETUP},
    'nativeCode':{n:H('2') for n in SCANNER},'reviewedHostCode':{n:H('3') for n in HOST_CODE},'legacyReceiptSha256':H('4'),
    'initialVersion':'v0.24.4','initialRevision':R('a'),'currentEnrollmentSha256':H('5'),'currentClaimSha256':H('6'),
    'currentTopologySha256':H('7'),'slots':REQUIRED.copy(),'fixtureSha256':sha(FIXTURE),'baselineFileHashes':{k:sha(v) for k,v in f.items()}}
   state={'version':review['initialVersion'],'enrollmentSha256':H('5'),'claimSha256':H('6'),'topologySha256':H('7'),'node':H('8')}
   h=types.SimpleNamespace(_read=lambda *a:{'roles':{'native-reader':{'id':H('9'),'image_id':I('a')}}})
   prod=types.SimpleNamespace(guard=lambda:state)
   original=pathlib.Path.read_text
   def text(path,*a,**kw):
    if str(path)=='/proc/meminfo':return 'MemAvailable: 6000000 kB\n'
    return original(path,*a,**kw)
   with patch('enroll_host_v2.os.geteuid',return_value=0),patch('enroll_host_v2.code_bytes',return_value=b'fixture'),patch('enroll_host_v2.find_legacy_terminal',return_value={'sourceSha':R('a'),'version':'v0.24.4'}),patch.dict(sys.modules,{'host_controller':h,'production_guard':prod}),patch('enroll_host_v2.NodeDocker',return_value=types.SimpleNamespace(read_slot=lambda n,k,p:f[k])),patch('enroll_host_v2.LocalDocker',return_value=types.SimpleNamespace(inspect=lambda *a:{'Id':H('9'),'Image':I('a'),'State':{'Running':True},'HostConfig':{'Memory':2*1024**3}})),patch.object(pathlib.Path,'read_text',text):
    before={str(p.relative_to(d)) for p in d.rglob('*')};r=precheck(d,review,previous,fixture)
    self.assertTrue(r['publicBaselineExact']);self.assertFalse(r['releaseAuthority']);self.assertFalse(r['installed'])
    self.assertEqual(before,{str(p.relative_to(d)) for p in d.rglob('*')})
    review['baselineFileHashes']['bundle']=H('0')
    with self.assertRaises(Refused):precheck(d,review,previous,fixture)
if __name__=='__main__':unittest.main()
