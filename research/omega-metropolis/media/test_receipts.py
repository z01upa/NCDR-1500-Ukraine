import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from readback import check
from size_resources import sizing

def sha(b):
    return hashlib.sha256(b).hexdigest()

class Receipts(unittest.TestCase):
    def test_sector_minimum_and_scope(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            (root/'map').write_bytes(b'm'*2049)
            (root/'index').write_bytes(b'i')
            pins=dict(map=sha(b'm'*2049),index=sha(b'i'))
            model=sizing(root,pins)
            self.assertEqual(model['minimum_data_frames'],3)
            self.assertEqual(model['corresponding_raw_data_bytes'],7056)
            self.assertFalse(model['fit_verified'])
            (root/'index').write_bytes(b'x')
            with self.assertRaisesRegex(ValueError,'hash mismatch'):
                sizing(root,pins)
            (root/'index').unlink()
            (root/'index').symlink_to(root/'map')
            with self.assertRaisesRegex(ValueError,'symlink'):
                sizing(root,pins)

    def test_separate_runs_and_stale_bytes(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            s=root/'source'
            s.write_bytes(b'OSM')
            recs=[]
            rows=dict(status='COMPLETE',source_sha256=sha(b'OSM'),config_sha256='1'*64,
                compiler_sha256='2'*64,outputs=dict(map=sha(b'def')))
            for i in ('A','B'):
                out=root/i
                out.mkdir()
                (out/'map').write_bytes(b'def')
                rec=out/'receipt.json'
                rec.write_text(json.dumps(rows))
                recs.append(rec)
            a,b=recs
            self.assertEqual(check(s,rows['source_sha256'],a,b),rows['outputs'])
            with self.assertRaisesRegex(ValueError,'separate'):
                check(s,rows['source_sha256'],a,a)
            path=b.parent/'map'
            path.write_bytes(b'bad')
            with self.assertRaisesRegex(ValueError,'stale output'):
                check(s,rows['source_sha256'],a,b)
            path.unlink()
            os.link(a.parent/'map',path)
            with self.assertRaisesRegex(ValueError,'alias'):
                check(s,rows['source_sha256'],a,b)

if __name__=='__main__':
    unittest.main()
