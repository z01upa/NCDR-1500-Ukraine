from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile
from check_pair import load, sha

class InputTests(unittest.TestCase):
    def test_missing_manifest_members_and_new_digest_rejected(self):
        with TemporaryDirectory() as d:
            p = Path(d)/'x.zip'
            with ZipFile(p, 'w') as z:
                z.writestr('a', b'a')
                z.writestr('SHA256SUMS', f'{sha(b"b")}  ./missing\n')
            with self.assertRaisesRegex(ValueError, 'digest'):
                load(p, '0'*64)
            with self.assertRaisesRegex(ValueError, 'coverage'):
                load(p, sha(p.read_bytes()))
