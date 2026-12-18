import hashlib
import unittest
from abc_lab import compile_reviewed,verify_detached,latin_projection

def sha(v):return hashlib.sha256(v).hexdigest()

class ABC(unittest.TestCase):
    def setUp(self):
        self.args=dict(order_pin=sha(b"BAC"),storage_pin=sha(b"AC~"),reviewed_terminal=126)
        self.parts=compile_reviewed(b"BAC",126,b"AC~",**self.args)

    def test_distinct_domains(self):
        self.assertEqual(verify_detached(self.parts,reviewed_order=b"BAC",reviewed_terminal=126,
                                         storage=b"AC~")["stored_not_in_repertoire"],[126])

    def test_frozen_subsequence_on_every_leave_one_out(self):
        import json
        from pathlib import Path
        corpus=json.loads(Path(__file__).with_name("ORIGINAL-ABC-AUDIT.json").read_bytes())["regions"]
        self.assertEqual(len(corpus),8)
        for holdout in corpus:
            training={r["alnum_space_projection"] for k,r in corpus.items() if k!=holdout}
            self.assertEqual(training,{latin_projection().decode()})
            self.assertIn(corpus[holdout]["alnum_space_projection"],training)

    def test_do_not_allocate(self):
        for order,tail,storage in ((b"ABC",126,b"AC~"),(b"BAC",0,b"AC~"),(b"BAC",None,b"AC~"),
                                   (b"BAC",126,b"AC!"),(b"BAA",126,b"AC~"),(b"BAC",65,b"AC~")):
            with self.assertRaises(ValueError):compile_reviewed(order,tail,storage,**self.args)

    def test_independent_controls(self):
        for k,v in (("native_prefix",b"anything"),("header_84_94",bytes(10)),("body_94_eof",b"ABC~"),
                    ("body_94_eof",b"BAC\0"),("body_94_eof",b"BAC!")):
            with self.assertRaises(ValueError):
                verify_detached({**self.parts,k:v},reviewed_order=b"BAC",reviewed_terminal=126,storage=b"AC~")

if __name__=="__main__":unittest.main()
