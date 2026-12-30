import pathlib,tempfile,unittest
from holder_kernel_continuity import incarnation,KernelContinuityRefused,NS
class KernelProof(unittest.TestCase):
 def test_exact_birth_cgroup_namespace_and_mount(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=pathlib.Path(tmp);p=root/'123';p.mkdir();(p/'ns').mkdir();(p/'root').mkdir()
   for n in NS:(p/'ns'/n).write_bytes(b'x')
   cid='a'*64;stat=p/'stat';stat.write_text('123 (process ) name) S '+('0 '*18)+'100 0\n')
   (p/'cgroup').write_text('0::/system.slice/docker-'+cid+'.scope\n');(p/'mountinfo').write_text('one\n')
   proof=incarnation(123,cid,root);self.assertEqual(proof[1],100)
   stat.write_text('123 (process ) name) S '+('0 '*18)+'101 0\n');self.assertNotEqual(incarnation(123,cid,root),proof)
   for state in ('Z','T','t'):
    stat.write_text('123 (process ) name) '+state+' '+('0 '*18)+'101 0\n')
    with self.assertRaises(KernelContinuityRefused):incarnation(123,cid,root)
   stat.write_text('123 (process ) name) S '+('0 '*18)+'100 0\n')
   (p/'cgroup').write_text('0::/system.slice/docker-'+cid+'0.scope\n')
   with self.assertRaises(KernelContinuityRefused):incarnation(123,cid,root)
   (p/'cgroup').write_text('0::/system.slice/docker-'+cid+'.scope\n')
   (p/'mountinfo').write_text('two\n');self.assertNotEqual(incarnation(123,cid,root),proof)
