import json,sys,tempfile,time,unittest
from pathlib import Path
from sanitized_process import safe_process

class SafeProcessTest(unittest.TestCase):
    def test_output_whitelist_and_durable_prefix(self):
        with tempfile.TemporaryDirectory() as d:
            log=Path(d).resolve()/'safe.jsonl'
            code="print('arbitrary-sensitive-fixture-content');print('FROZEN_HOLDER_STARTED writer');print('NODE_HYDRATION {\"method\":\"getBlocks\",\"attempt\":1,\"result\":\"pass\"}');print('NO_RAW private');print('NODE_SEQUENTIAL_HYDRATION_CLIENT_PASS')"
            rc,events,raw=safe_process([sys.executable,'-B','-c',code],3,log)
            self.assertEqual(rc,0)
            saved=log.read_bytes()
            self.assertNotIn(b'arbitrary-sensitive',saved)
            self.assertNotIn(b'private',saved)
            self.assertEqual([e['marker'] for e in events],['FROZEN_HOLDER_STARTED','NODE_HYDRATION','NODE_SEQUENTIAL_HYDRATION_CLIENT_PASS'])
            self.assertIn(b'getBlocks',raw)
            self.assertEqual(len(saved.splitlines()),3)
    def test_timeout_preserves_only_typed_prefix(self):
        with tempfile.TemporaryDirectory() as d:
            log=Path(d).resolve()/'safe.jsonl';started=time.monotonic()
            with self.assertRaises(ValueError):
                safe_process([sys.executable,'-u','-B','-c',"import time;print('FROZEN_HOLDER_STARTED node');time.sleep(60)"],.2,log)
            self.assertLess(time.monotonic()-started,10)
            self.assertEqual(json.loads(log.read_text())['marker'],'FROZEN_HOLDER_STARTED')
