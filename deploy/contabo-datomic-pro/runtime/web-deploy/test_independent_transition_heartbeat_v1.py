import unittest
from test_normal_prior_restore_v4 import NormalPriorRecovery
from test_healthy_checkpoint_v5 import HealthyCheckpoint
from test_prior_restore_reconciliation_v2 import verify,NOW
from plan_contract import sha
from independent_recovery_entry_v1 import transition_lineage
from independent_recovery_machine_v1 import envelope,parse
from independent_recovery_v1 import Enrollment
import normal_prior_restore_v4 as v4
import healthy_checkpoint_v5 as v5
class TransitionHeartbeat(unittest.TestCase):
 def test_v4_and_v5_old_profile_heartbeat_after_owner_delay(self):
    v=NormalPriorRecovery();v.setUp();self.addCleanup(v.doCleanups);_,r=v.run_stage();rr=v4.signed(r,v4.ROOT_PROTOCOL,verify(v.x.key))
    a,b=transition_lineage(rr,v4.ROOT_PROTOCOL);self.assertEqual(a,v.lineage['normalLineageSha256']);self.assertEqual(b,v.lineage['normalPriorReleaseReceiptSha256'])
    # Always keep the verified old profile+normal-lineage pins during the
    # new-normal / old-independent transition, even beyond Site 90s freshness.
    e=Enrollment(rr['oldProfileSha256'],rr['parentRootReceiptSha256'],sha(b'independent'),a,b)
    d={'kind':'recovery-root-heartbeat-v1','profileSha256':e.profile_sha,'codeManifestSha256':e.manifest_sha,'parentRootReceiptSha256':e.parent_root_sha,'normalLineageSha256':e.normal_lineage_sha,'normalPriorReleaseReceiptSha256':e.normal_prior_sha,'releaseAuthority':False}
    raw=envelope('heartbeat-root',d,v.x.key,NOW+301);self.assertEqual(parse('heartbeat-root',raw,NOW+301,verify(v.x.key)),d)
    c=HealthyCheckpoint();c.setUp();self.addCleanup(c.doCleanups);_,r=c.stage();rr=v5.signed(r,v5.ROOT_PROTOCOL,verify(c.z.root))
    self.assertEqual(transition_lineage(rr,v5.ROOT_PROTOCOL),(c.lineage['normalLineageSha256'],c.lineage['normalPriorReleaseReceiptSha256']))
    empty={**rr,'normalLineageSha256':sha(b'[]'),'normalPriorReleaseReceiptSha256':rr['parentRootReceiptSha256'],'oldBaselineSha256':rr['oldBaselineSeedSha256']}
    self.assertEqual(transition_lineage(empty,v5.ROOT_PROTOCOL),(None,None))
    with self.assertRaises(ValueError):transition_lineage(empty,v4.ROOT_PROTOCOL)
