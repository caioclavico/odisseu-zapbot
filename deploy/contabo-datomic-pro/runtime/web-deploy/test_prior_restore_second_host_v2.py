"""Synthetic physical archive evidence boundary; no real host running."""
import copy,unittest
from unittest.mock import patch
from types import SimpleNamespace
from pathlib import Path
import prior_restore_host_v2 as host
from prior_restore_reconciliation_v2 import canonical,sha
from claim_promotion_v2 import pin_edn
from plan_contract import Refused
import test_prior_restore_reconciliation_v2 as prior_fixture
class ArchiveChain(unittest.TestCase):
    setUp=prior_fixture.PriorRestoreTest.setUp
    repin=prior_fixture.PriorRestoreTest.repin
    def physical_fixture(self):
        prior_fixture.PriorRestoreTest.second(self)
        first=self.r['readmitted'];top=first['topologySha256']
        enrollment=canonical({'claimSha256':first['newClaimSha256'],'topologySha256':top,'releaseAuthority':False})
        first['enrollmentSha256']=sha(enrollment)
        release=canonical({'claimSha256':first['newClaimSha256'],'topologySha256':top,'releaseAuthority':True})
        attempt=canonical({'claimSha256':first['newClaimSha256'],'topologySha256':top,'sourceFrozen':True})
        log=b'synthetic exact READY log';proof=b'synthetic exact fresh proof'
        self.r['second/release.complete']['releaseLogSha256']=sha(log)
        self.r['second/release.complete']['freshProofSha256']=sha(proof)
        mark=b'authorized root lifecycle maintenance\n'
        files={host.CUT/first['stage']/'REVOKED':(0o400,mark),
               host.SECOND/'old-revoked-marker':(0o400,mark),
               host.SECOND/'original-release':(0o444,release),
               host.SECOND/'original-attempt':(0o400,attempt),
               host.SECOND/'original-enrollment':(0o400,enrollment),
               host.SECOND/'original-pins':(0o444,pin_edn(self.physical.witness_pins(self.r['new-claim']))),
               host.SECOND/'prior-release.log':(0o600,log),
               host.SECOND/'fresh-release-proof.log':(0o600,proof)}
        return files
    def check(self,files):
        def read(path,mode=0o400,limit=65536):
            expected,body=files[path]
            self.assertEqual(mode,expected)
            return body
        with patch.object(host.os.path,'lexists',return_value=True),patch.object(host,'read',side_effect=read):
            return host.verify_recovery_chain(SimpleNamespace(c=self.physical),self.r,self.failed,self.p)
    def test_exact_second_archive_selects_latest(self):
        files=self.physical_fixture();result=self.check(files)
        self.assertEqual(result['readmitted'],self.r['second/readmitted'])
        self.assertEqual(result['old-claim'],self.r['new-claim'])
    def test_first_revocation_missing_or_changed_refuses(self):
        files=self.physical_fixture();p=host.CUT/self.r['readmitted']['stage']/'REVOKED'
        files[p]=(0o400,b'not-authorized')
        with self.assertRaises(Refused):self.check(files)
    def test_archived_release_marker_drift_refuses(self):
        files=self.physical_fixture();p=host.SECOND/'original-release'
        files[p]=(0o444,canonical({'claimSha256':'0'*64,'topologySha256':self.r['readmitted']['topologySha256'],'releaseAuthority':True}))
        with self.assertRaises(Refused):self.check(files)
    def test_second_fresh_proof_log_drift_refuses(self):
        files=self.physical_fixture();files[host.SECOND/'fresh-release-proof.log']=(0o600,b'wrong')
        with self.assertRaises(Refused):self.check(files)
    def test_second_incomplete_ledger_never_falls_back(self):
        with patch.object(host.os.path,'lexists',return_value=True),patch.object(host,'recovery_bytes_at',side_effect=[{'first':b'first'},Refused('incomplete')]):
            with self.assertRaises(Refused):host.recovery_bytes()
