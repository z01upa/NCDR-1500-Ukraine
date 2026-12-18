import unittest
from author_geo import compile_plan,fingerprint
from hierarchy_gate import check_runs,compile_checked

SPEC={"edition":"lab","cty_sha256":"0"*64,"city_ids":["a","b","c"],
      "cny_for_city":{"a":"x","b":"y","c":"x"},"stt_for_cny":{"x":"z","y":"z"}}
IDS={"a","b","c","x","y","z"}


class RunTests(unittest.TestCase):
    def test_cny_reentry_under_same_stt_previously_passed(self):
        kwargs={"approved_plan":fingerprint(SPEC),"known_ids":IDS}
        self.assertEqual(compile_plan(SPEC,**kwargs)["city_to_cny"],[0,1,0])
        with self.assertRaisesRegex(ValueError,"CTY→CNY: noncontiguous"):
            compile_checked(SPEC,**kwargs)

    def test_preserves_reviewed_valid_plan(self):
        spec={**SPEC,"cny_for_city":{"a":"x","b":"x","c":"y"}}
        args={"approved_plan":fingerprint(spec),"known_ids":IDS}
        self.assertEqual(compile_checked(spec,**args),compile_plan(spec,**args))

    def test_reversed_stt_order_rejected(self):
        with self.assertRaisesRegex(ValueError,"CNY→STT: noncontiguous"):
            check_runs([0,1],[1,0],2)

    def test_boolean_is_not_ordinal(self):
        with self.assertRaisesRegex(ValueError,"invalid ordinal"):
            check_runs([False],[0],1)

    def test_unused_group_rejected(self):
        with self.assertRaises(ValueError):
            check_runs([0,0],[0,0],1)

    def test_more_than_one_byte_of_groups(self):
        records=list(range(257))
        result=check_runs(records,records,257)
        self.assertEqual(result["stt_runs"],257)
        self.assertIsNone(result["stt_plus_60_native"])
        self.assertFalse(result["native_accepted"])
