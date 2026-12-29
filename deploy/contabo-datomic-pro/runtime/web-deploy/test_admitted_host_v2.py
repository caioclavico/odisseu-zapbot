import os,pathlib,tempfile,unittest,copy
from unittest.mock import patch
from admitted_host_v2 import Host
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
if __name__=='__main__':unittest.main()
