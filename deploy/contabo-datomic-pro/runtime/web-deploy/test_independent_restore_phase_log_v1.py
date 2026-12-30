"""Use real filesystem modes, an actual child and controlled synthetic data."""
import os,pathlib,stat,subprocess,tempfile,unittest
from unittest.mock import patch
import independent_recovery_restore_v1 as subject

class PhaseLog(unittest.TestCase):
 def setUp(self):
    self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.d=pathlib.Path(self.tmp.name).resolve();self.code=self.d/'phase.py';self.code.write_text("print('EXACT_SYNTHETIC_PHASE_PASS')\n")
    self.log=self.d/'phase.log';self.original_read=subject.read
 def run_phase(self,umask):
    previous=os.umask(umask)
    try:
      # Production requires UID0; local CI user supplies own exact UID only
      # in fixture while exercising all actual path/mode/link/size checks.
      def exact_read(path,uid=0,mode=(0o400,),limit=1024*1024):
        self.assertEqual(uid,0)
        return self.original_read(path,uid=os.getuid(),mode=mode,limit=limit)
      with patch.object(subject,'read',exact_read):
        return subject.run(self.code,[],rb'^EXACT_SYNTHETIC_PHASE_PASS$',10,self.log)
    finally:os.umask(previous)
 def test_sudo_default_umask_022(self):
    self.assertEqual(self.run_phase(0o022),b'EXACT_SYNTHETIC_PHASE_PASS\n')
    self.assertEqual(stat.S_IMODE(self.log.stat().st_mode),0o600)
 def test_strict_umask_still_exact_mode(self):
    self.assertEqual(self.run_phase(0o777),b'EXACT_SYNTHETIC_PHASE_PASS\n')
    self.assertEqual(stat.S_IMODE(self.log.stat().st_mode),0o600)
 def test_existing_log_refuses_before_side_effect(self):
    self.log.write_bytes(b'original\n')
    self.code.write_text("raise SystemExit('must not execute')\n")
    with patch.object(subject.subprocess,'run',side_effect=AssertionError('must not execute')):
      with self.assertRaises(FileExistsError):self.run_phase(0o022)
    self.assertEqual(self.log.read_bytes(),b'original\n')
 def test_symlink_refuses_before_side_effect(self):
    dest=self.d/'target';dest.write_bytes(b'original\n');self.log.symlink_to(dest)
    with patch.object(subject.subprocess,'run',side_effect=AssertionError('must not execute')):
      with self.assertRaises(FileExistsError):self.run_phase(0o022)
    self.assertEqual(dest.read_bytes(),b'original\n')
 def test_failed_child_preserves_exact_log_and_refuses(self):
    self.code.write_text("print('EXACT_SYNTHETIC_PHASE_PASS')\nraise SystemExit(2)\n")
    with self.assertRaisesRegex(ValueError,'sealed-phase-refused-preserved'):self.run_phase(0o022)
    self.assertEqual(self.log.read_bytes(),b'EXACT_SYNTHETIC_PHASE_PASS\n')
    self.assertEqual(stat.S_IMODE(self.log.stat().st_mode),0o600)
