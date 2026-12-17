from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent))
from build import ROOT, NAME, RECEIPT, run

class Factory(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            a,b = Path(tmp)/'a',Path(tmp)/'b'
            s = ROOT/'smoke.osm'
            self.assertEqual(run(s,a),run(s,b))
            self.assertEqual(run(s,a,True)['independent_logical_edges'],3)
            for name in NAME, RECEIPT:
                p = a/name
                raw = p.read_bytes()
                self.assertEqual(raw,(b/name).read_bytes())
                p.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
                with self.assertRaises(ValueError):
                    run(s,a,True)
                p.write_bytes(raw)
            x = Path(tmp)/'alternate.osm'
            x.write_bytes(s.read_bytes().replace(b'1.00011',b'1.00012'))
            with self.assertRaises(ValueError):
                run(x,a,True)
            with self.assertRaises(FileExistsError):
                run(s,a)

if __name__=='__main__': unittest.main()
