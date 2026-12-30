import unittest
from topology_cycle_guard import TopologyCycleGuard
from physical_topology import TopologyRefused
class Guard(unittest.TestCase):
    def test_prior_commits_only_after_two_accepted_observations(self):
        seen=[]
        def verifier(**kw):
            seen.append(kw);return {"holder_continuity_sha256":"a"*64}
        g=TopologyCycleGuard(verifier,lambda:10)
        g.begin();g.observe();g.observe()
        self.assertIsNone(g.previous);self.assertEqual(seen[0]["absolute_deadline"],25.5)
        self.assertTrue(seen[0]["consume_resample"]());self.assertFalse(seen[1]["consume_resample"]())
        g.finish(True);self.assertEqual(g.previous,"a"*64)
        g.begin();g.observe();g.observe();self.assertEqual(seen[-1]["prior_continuity"],"a"*64)
        self.assertTrue(seen[-1]["consume_resample"]());g.finish(False)
        self.assertEqual(g.previous,"a"*64)
        with self.assertRaises(TopologyRefused):g.begin()
    def test_drift_and_incomplete_do_not_commit(self):
        for results in (["a"*64],["a"*64,"b"*64]):
            it=iter(results);g=TopologyCycleGuard(lambda **_:{"holder_continuity_sha256":next(it)})
            g.begin()
            g.observe()
            if len(results)>1:
                with self.assertRaises(TopologyRefused):g.observe()
            with self.assertRaises(TopologyRefused):g.finish(True)
            self.assertIsNone(g.previous)
