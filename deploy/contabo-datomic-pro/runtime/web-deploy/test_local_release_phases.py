import pathlib,tempfile,unittest
from unittest.mock import patch
from plan_contract import canonical,Refused
from local_release_phases import verify_journal,exact_live,phase_action
class LocalReleasePhaseTest(unittest.TestCase):
 def test_exact_active_intent_and_guard_order(self):
  q={'ticket':'a'*48,'planSha256':'b'*64,'phase':'claimed','state':'complete'}
  with patch('local_release_phases.read',side_effect=lambda *a:canonical(q)):
   with self.assertRaises(Refused):verify_journal(pathlib.Path('/tmp'),'writer_drained','a'*48,'b'*64)
   q.update(phase='writer_drained',state='in-progress');self.assertEqual(verify_journal(pathlib.Path('/tmp'),'writer_drained','a'*48,'b'*64),q)
   with self.assertRaises(Refused):verify_journal(pathlib.Path('/tmp'),'writer_drained','c'*48,'b'*64)
   with self.assertRaises(Refused):verify_journal(pathlib.Path('/tmp'),'fresh_release_guard','a'*48,'b'*64)
   q.update(phase='frozen_verified',state='complete');self.assertEqual(verify_journal(pathlib.Path('/tmp'),'fresh_release_guard','a'*48,'b'*64),q)
 def test_production_pin_drift_refuses(self):
  p=dict(currentEnrollmentSha256='a',currentTopologySha256='b',currentClaimSha256='c',currentNodeImage='old',currentWriterImage='writer',candidateNodeImage='new',version='v0.24.4')
  s=dict(enrollmentSha256='a',topologySha256='b',claimSha256='c',nodeImage='old',writerImage='writer',version='v0.24.3')
  with patch('local_release_phases.guard',return_value=s):
   self.assertEqual(exact_live(p),s);s['nodeImage']='other'
   with self.assertRaises(Refused):exact_live(p)
   s.update(nodeImage='new',version='v0.24.4');self.assertEqual(exact_live(p,'v0.24.4'),s)
   s['writerImage']='other'
   with self.assertRaises(Refused):exact_live(p,'v0.24.4')
