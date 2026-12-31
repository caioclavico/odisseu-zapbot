import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from journal import Journal, JournalError


class JournalTest(unittest.TestCase):
    def test_reopens_after_process_exit_and_excludes_second_owner(self):
        with tempfile.TemporaryDirectory() as directory:
            code = "from journal import Journal; import os,sys; j=Journal(sys.argv[1]); j.append('intent','start'); os._exit(0)"
            subprocess.run([sys.executable, '-c', code, directory], check=True)
            with Journal(directory) as journal:
                self.assertEqual(journal.records, [{'seq': 1, 'event': 'intent', 'phase': 'start'}])
                with self.assertRaises(BlockingIOError):
                    Journal(directory)
                journal.append('complete', 'start')
            with Journal(directory) as journal:
                self.assertEqual(len(journal.records), 2)

    def test_incomplete_or_invalid_record_stops_recovery(self):
        for data in (b'{"seq":1', b'{"seq":2}\n'):
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / 'journal.jsonl'
                path.write_bytes(data)
                path.chmod(0o600)
                with self.assertRaises(JournalError):
                    Journal(directory)


if __name__ == '__main__':
    unittest.main()
