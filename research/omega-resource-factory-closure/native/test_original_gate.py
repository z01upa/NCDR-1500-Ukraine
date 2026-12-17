import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from original_gate import review

class TestGate(unittest.TestCase):
    def test_evidence_is_separate(self):
        with TemporaryDirectory() as d:
            folder=Path(d)
            self.assertEqual(sum(map(len,review(folder).values())),12)
            (folder/'cold-A.png').write_bytes(b'test')
            (folder/'cold-B.png').touch()
            (folder/'reopen-B.png').write_bytes(b'test')
            (folder/'cold-open.png').write_bytes(b'x')
            (folder/'cold-open.jpg').write_bytes(b'y')
            (folder/'disc-label.jpg').symlink_to('cold-A.png')
            rows=review(folder)
            self.assertEqual(rows['menu']['cold-A'],'REUSED: REVIEW')
            self.assertEqual(rows['menu']['reopen-B'],'REUSED: REVIEW')
            self.assertEqual(rows['menu']['cold-B'],'EMPTY')
            self.assertEqual(rows['open']['cold-open'],'AMBIGUOUS')
            self.assertEqual(rows['carrier']['disc-label'],'NOT_REGULAR')
            self.assertEqual(rows['provider DBVersion']['cold-provider-version'],'MISSING')
