from decimal import Decimal
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
from residual import fixture, independently_check_fixture, provenance


class Residual(unittest.TestCase):
    def test_detached_distinct_heads(self):
        self.assertEqual(independently_check_fixture(fixture()),
                         "8c4dab64df9821c0dbc6d787e8a3eaed124b650b47924a9955d1c261fa76bf95")

    def test_same_slot_and_zero_word_are_not_valid_controls(self):
        with self.assertRaisesRegex(ValueError,"incidence mismatch"):
            independently_check_fixture(fixture(end_slot=0))
        with self.assertRaisesRegex(ValueError,"positive reserved synthetic word"):
            independently_check_fixture(fixture(raw_s5_word=0))

    def test_original_distance_not_quantized_distance(self):
        a=(Decimal("1"),Decimal("1"))
        b=(Decimal("1.0000001"),Decimal("1"))
        self.assertEqual(provenance(a,a),("SOURCE_DEGENERATE",0))
        evidence,metres=provenance(a,b)
        self.assertEqual(evidence,"POSITIVE_SOURCE_DISTANCE")
        self.assertTrue(0.01<metres<0.02)
        with self.assertRaisesRegex(ValueError,"current grid"):
            provenance(a,(Decimal("1.01"),Decimal("1")))


if __name__=="__main__":
    unittest.main()
