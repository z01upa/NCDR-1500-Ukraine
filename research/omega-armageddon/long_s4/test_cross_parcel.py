import unittest
from cross_parcel import build, check, verify

class EndToEnd(unittest.TestCase):
    def test_byte_fixture_exact_reciprocal_incidence(self):
        blob,actual=build()
        check(actual)
        verify(blob,lab_long_s4=True)
        with self.assertRaises(ValueError):
            verify(blob)

    def test_missing_edge_is_rejected_by_source_oracle(self):
        blob,actual=build(omit=101)
        verify(blob,lab_long_s4=True)
        with self.assertRaisesRegex(ValueError,"incidence mismatch"):
            check(actual)

    def test_inverted_long_head_side(self):
        blob,_=build(bad_side=True)
        with self.assertRaises(ValueError):
            verify(blob,lab_long_s4=True)
