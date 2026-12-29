import tempfile,pathlib,unittest
from unittest.mock import patch
from test_node_successor_v2 import files,FIXTURE
from node_successor_v2 import NodePolicy,REQUIRED
from pack_node_successor_v2 import pack_from_trees
from test_lifecycle_v2 import H,R
from plan_contract import sha,Refused
class PackBoundTest(unittest.TestCase):
 def test_highly_compressible_uncompressed_artifact_refused(self):
  with tempfile.TemporaryDirectory() as td:
   d=pathlib.Path(td);policy=NodePolicy(H('7'),REQUIRED.copy(),sha(FIXTURE))
   for name,version in [('old','0.24.4'),('new','0.24.5')]:
    f=files(version);f['bundle']+=b' '*600
    for k,b in f.items():
     p=d/name/REQUIRED[k].removeprefix('/app/');p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
   with patch('pack_node_successor_v2.MAX_ENTRY',1200):
    with self.assertRaises(Refused):pack_from_trees(d/'old',d/'new',policy,R('a'),R('b'),'v0.24.4','v0.24.5')
if __name__=='__main__':unittest.main()
