import os,pathlib,tempfile,unittest,copy,types,subprocess
from unittest.mock import patch
from admitted_host_v2 import Host,native_attempt_result,SCANNER
from native_checkpoint_v2 import native_id_sha,observation_checkpoint
from candidate_builder import exclusive
from plan_contract import canonical,sha,Refused
from test_lifecycle_v2 import H
from preparation_bridge import read_exact as actual_read
class HostEvidenceTest(unittest.TestCase):
 def test_cache_requires_exact_fresh_basis_identity_schema_and_receipt(self):
  with tempfile.TemporaryDirectory() as td:
   d=pathlib.Path(td).resolve();h=Host.__new__(Host);h.base=d;h.scans=d/'scans';h.scans.mkdir(mode=0o700)
   ids={'pokemon':'odisseu-pokemon-test','platform':'odisseu-platform-test'}
   observations={role:{'idSha256':native_id_sha(v),'basis':10,'schema':{'count':1,'sha256':H('1')},
             'current':{'count':2,'sha256':H('2')},'history':{'count':3,'sha256':H('3')}} for role,v in ids.items()}
   cp=observation_checkpoint(observations)
   h.cfg={'initial':{'schemaSha256':sha(canonical({k:r['schema'] for k,r in observations.items()}))}}
   h.native_ids=lambda _:ids
   n=H('4');p=h.scans/n;p.mkdir(mode=0o700)
   rec={'status':'NATIVE_SOURCE_CHECKPOINT_VERIFIED_NO_RELEASE','nonce':n,'checkpoint':cp,'observations':observations,'releaseAuthority':False}
   digest=exclusive(p/('native-source-'+n+'.json'),canonical(rec));exclusive(d/'native-cache.json',canonical({'nonce':n,'receiptSha256':digest}))
   x={'retirement':{'bases':{'pokemon-db-basis':9,'platform-db-basis':9}}}
   with patch('admitted_host_v2.read_exact',side_effect=lambda path,uid,mode,limit:actual_read(path,os.getuid(),mode,limit)):
    cached=h.cached_checkpoint(x,cp['basis'],H('5'))
    self.assertEqual(cached['checkpoint'],cp);self.assertNotEqual(cached['receiptSha256'],digest)
    self.assertIsNone(h.cached_checkpoint(x,{'pokemon':11,'platform':10},H('5')))
    before=set(h.scans.iterdir())
    historical=h.cached_checkpoint(x,{'pokemon':11,'platform':10},H('5'),exact=False)
    self.assertEqual(historical['checkpoint'],cp);self.assertEqual(historical['receiptSha256'],digest)
    self.assertEqual(set(h.scans.iterdir()),before)
    self.assertNotEqual(historical['checkpoint']['basis'],{'pokemon':11,'platform':10})
    with self.assertRaises(Refused):h.cached_checkpoint(x,{'pokemon':9,'platform':10},H('5'),exact=False)
    h.native_ids=lambda _:{**ids,'pokemon':'odisseu-pokemon-foreign'}
    with self.assertRaises(Refused):h.cached_checkpoint(x,cp['basis'],H('5'))
 def test_stage_after_promotion_does_not_filter_old_holder(self):
  with tempfile.TemporaryDirectory() as td:
   d=pathlib.Path(td).resolve();h=Host.__new__(Host)
   h.journal=lambda:{'phase':'candidate_readmitted'};h.transaction=lambda:d
   (d/'staged').mkdir();top={'roles':{'node':{'id':H('1')}}}
   exclusive(d/'staged'/'candidate-topology.json',canonical(top))
   with patch('admitted_host_v2.read_exact',side_effect=lambda path,uid,mode,limit:actual_read(path,os.getuid(),mode,limit)):
    self.assertIsNone(h.staged_top({'top':top}))
 def test_native_process_classification_never_persists_raw_output(self):
  secret=b'SYNTHETIC_SECRET_NOT_ALLOWED'
  a=native_attempt_result(2,b'NATIVE_SOURCE_CHECKPOINT_REFUSED_NO_RELEASE fresh-basis native-refusal\n',secret+b' Syntax error',True)
  self.assertEqual((a['stage'],a['classification']),('fresh-basis','native-refusal'))
  self.assertTrue(a['stderrCategories']['compile']);self.assertNotIn(secret,canonical(a))
  noisy=(secret+b'\n')*900+b'NATIVE_SOURCE_CHECKPOINT_REFUSED_NO_RELEASE fresh-basis native-refusal\n'
  c=native_attempt_result(2,noisy,b'',True)
  self.assertEqual(c['stage'],'fresh-basis');self.assertEqual(c['classification'],'native-refusal')
  self.assertNotIn(secret,canonical(c));self.assertEqual(c['stdoutBytes'],len(noisy))
  duplicate=noisy+b'NATIVE_SOURCE_CHECKPOINT_REFUSED_NO_RELEASE history unsupported-native-value\n'
  self.assertEqual(native_attempt_result(2,duplicate,b'',True)['stage'],'unclassified')
  self.assertEqual(native_attempt_result(0,noisy,b'',True)['status'],'NATIVE_SCANNER_PROCESS_REFUSED_PRESERVED')
  b=native_attempt_result(2,b'NATIVE_SOURCE_CHECKPOINT_REFUSED_NO_RELEASE rogue-label arbitrary-label\n',secret,True)
  self.assertEqual((b['stage'],b['classification']),('unclassified','unclassified'))
  self.assertEqual(native_attempt_result(0,b'valid',b'',True)['status'],'NATIVE_SCANNER_PROCESS_RETURNED_NO_RELEASE')
  for result in (native_attempt_result(0,b'valid',b'',False),native_attempt_result(0,b'',b'',True),native_attempt_result(None,b'',b'',False,timeout=True)):
   self.assertEqual(result['status'],'NATIVE_SCANNER_PROCESS_REFUSED_PRESERVED')
 def test_failed_scan_durable_intent_and_sanitized_result_no_cache(self):
  with tempfile.TemporaryDirectory() as td:
   h=Host.__new__(Host);h.base=pathlib.Path(td).resolve();h.scans=h.base/'native-observations';h.scans.mkdir(mode=0o700)
   cp=b'/synthetic/classpath';image='sha256:'+H('a');cid=H('b');item={'id':cid,'image_id':image}
   h.cfg={'proImage':image,'nativeClasspathSha256':sha(cp)}
   h.native_code={n:b'synthetic fixture' for n in SCANNER}
   h.docker=types.SimpleNamespace(inspect=lambda *a:{'Id':cid,'Image':image,'State':{'Running':True,'Pid':42},'HostConfig':{'Memory':1536*1024**2}},call=lambda *a:cp)
   h.signed_bases=lambda x:({'pokemon':1,'platform':1},H('c'))
   h.cached_checkpoint=lambda *a:None
   secret=b'SYNTHETIC_SECRET_NOT_ALLOWED'
   def fail(*a,**kw):
    jobs=list(h.scans.iterdir());self.assertEqual(len(jobs),1);self.assertTrue((jobs[0]/'scan-intent.json').is_file())
    return subprocess.CompletedProcess(a,2,b'NATIVE_SOURCE_CHECKPOINT_REFUSED_NO_RELEASE history unsupported-native-value\n',secret)
   with patch('admitted_host_v2.subprocess.run',side_effect=fail):
    with self.assertRaisesRegex(Refused,'admitted-native-scan'):h.scan({'top':{'roles':{'native-reader':item}}})
   job=next(h.scans.iterdir());r=(job/'scan-result.json').read_bytes()
   self.assertIn(b'unsupported-native-value',r);self.assertNotIn(secret,r);self.assertFalse((h.base/'native-cache.json').exists())
 def test_open_observe_uses_signed_live_basis_and_retained_proof_without_scan(self):
  from test_lifecycle_v2 import live
  from root_node_controls_v2 import ROLES
  h=Host.__new__(Host);prior=live();cp=prior['checkpoint'];top={'roles':{k:{'id':H(str(i+1)),'image_id':'sha256:'+H('a')} for i,k in enumerate(ROLES)}}
  x={'identity':prior['identity'],'top':top,'stage':pathlib.Path('/fixture'),'pins':{},'retirement':{'bases':{}},
     'proof':types.SimpleNamespace(http=lambda *a:{'status':'ok','whatsapp':'READY','chromium':True},frame=lambda *a:H('5'))}
  h.context=lambda:x;h.service=lambda:{'ActiveState':'active','ExecStart':'fixture','Result':'success','MainPID':'42'}
  h.hostpins=lambda x:None;h.source=lambda x:True
  h.t=types.SimpleNamespace(verify_local_preflight=lambda *a:{'status':'TOPOLOGY_VERIFIED_NO_AUTHORITY'})
  h.docker=types.SimpleNamespace(inspect=lambda *a:{'State':{'Running':True,'Pid':42}})
  bases={'pokemon':cp['basis']['pokemon']+1,'platform':cp['basis']['platform']+1}
  h.signed_bases=lambda x:(bases,H('9'))
  def cached(x,bases,evidence,*,exact=True):
   self.assertFalse(exact);return {'checkpoint':cp,'receiptSha256':H('4')}
  h.cached_checkpoint=cached
  h.scan=lambda *a,**kw:self.fail('full scan forbidden in open live check')
  v={'phase':'open','activeReads':0,'activeWrites':0,'admittedWrites':7,'completedWrites':7,'failedWrites':0}
  with patch('admitted_host_v2.exact_exec_start',return_value=x['stage']/'controller.py'),patch('admitted_host_v2.LinuxOps',return_value=types.SimpleNamespace(writer_http=lambda *a:v)):
   s=h.observe()
  self.assertEqual(s['checkpoint'],cp);self.assertEqual(s['nativeLive']['basis'],bases);self.assertTrue(s['writerOpen'])
if __name__=='__main__':unittest.main()
