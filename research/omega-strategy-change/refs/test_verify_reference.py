from hashlib import sha256
from pathlib import Path
import tempfile
import unittest

from verify_reference import verify

class Reference(unittest.TestCase):
    def test_verified_and_negatives(self):
        data = b"author synthetic fixture"
        row = {"path": "DB/SYN.FEA", "bytes": len(data), "sha256": sha256(data).hexdigest()}
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "opaque"
            p.write_bytes(data)
            self.assertEqual(verify({"CD_7184": {"inventory": [row]}}, "CD_7184", "FEA", p), "DB/SYN.FEA")
            for n, items, r in [
                ("wrong edition", [{**row, "sha256": "0"*64}], "CD_7184"),
                ("duplicate", [row, row], "CD_7184"),
                ("update medium", [row], "CD_7190"),
                ("size conflict", [{**row, "bytes": len(data)+1}], "CD_7184"),
            ]:
                with self.subTest(n=n), self.assertRaises(ValueError):
                    verify({r: {"inventory": items}}, r, "FEA", p)
