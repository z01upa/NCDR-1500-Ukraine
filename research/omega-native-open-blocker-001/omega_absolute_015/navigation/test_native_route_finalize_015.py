"""Independent scoped numeric contracts; tests never send invalid inputs to stock."""
import json
from pathlib import Path
import unittest

from native_route_finalize_015 import BASE, NO_GO, pairs_guarded
from native_route_endpoint_fraction_015 import bucket, examples

HERE=Path(__file__).resolve().parent


class RetainedWindows(unittest.TestCase):
    def test_exact_capacity_is_direction_invariant(self):
        self.assertEqual(pairs_guarded(0x100,3,3,0),(0x100,0,0))
        self.assertEqual(pairs_guarded(0x100,3,3,1),(0x100,0,0))

    def test_front_keeps_suffix(self):
        self.assertEqual(pairs_guarded(0x100,5,3,0),(0x118,0x100,2))

    def test_back_keeps_prefix(self):
        self.assertEqual(pairs_guarded(0x100,5,3,1),(0x100,0x124,2))

    def test_unsupported_capacity_and_side_rejected_before_native(self):
        for cap,count,side in [(2,3,0),(9,3,1),(3,0,1),(5,3,2),(True,1,0)]:
            with self.subTest(args=(cap,count,side)), self.assertRaises(ValueError):
                pairs_guarded(0x100,cap,count,side)

    def test_published_actual_route_receipt_keeps_numeric_scopes_separate(self):
        r=json.loads((HERE/"NAV-RETAINED-ROUTE-015.json").read_bytes())
        self.assertEqual((r["base_commit"],r["release"]),(BASE,NO_GO))
        self.assertFalse(r["route_calculation_live"])
        self.assertFalse(r["route_finalization_complete"])
        self.assertEqual(len(r["original_local_post_row_controls"]),3)
        self.assertEqual(r["new_full_release_criteria"],[])
        for actual in r["original_local_post_row_controls"]:
            for exact,spare in zip(actual["exact_capacity"],actual["spare_capacity"],strict=True):
                self.assertEqual(exact["retained_rows_sha256"],spare["retained_rows_sha256"])
                self.assertEqual((exact["reported_unused_rows"],spare["reported_unused_rows"]),(0,2))
                self.assertTrue(spare["stopped_before_provider_prerequisite"])
                self.assertNotEqual(actual["shared_join_raw_score"],
                                    actual["independent_unique_edge_candidate_score"])
                self.assertNotEqual(actual["original_S5_length_units_sum"],
                                    actual["shared_join_raw_score"])


class EndpointQuantization(unittest.TestCase):
    def test_all_buckets_for_supported_normal_length(self):
        self.assertEqual([bucket(120,i) for i in range(0,121,20)],list(range(1,8)))

    def test_positions_at_exact_transition(self):
        self.assertEqual([bucket(120,p) for p in (9,10,29,30,109,110)],[1,2,2,3,6,7])

    def test_half_length_round_not_plain_floor(self):
        self.assertNotEqual(bucket(120,19), 1+6*19//120)
        self.assertEqual(bucket(120,19),2)

    def test_finite_shape(self):
        p=examples(237)
        self.assertEqual(p[0],0)
        self.assertEqual(p[-1],237)
        self.assertEqual({bucket(237,a) for a in p},set(range(1,8)))

    def test_invalid_lengths_and_positions_refused_without_native(self):
        for length,pos in [(0,0),(7,-1),(7,8),(65536,0),(True,0),(1,False)]:
            with self.subTest(args=(length,pos)), self.assertRaises(ValueError):
                bucket(length,pos)


if __name__=="__main__":
    unittest.main()

