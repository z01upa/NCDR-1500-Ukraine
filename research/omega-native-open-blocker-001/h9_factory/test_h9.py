from copy import deepcopy
from pathlib import Path
import json
import unittest

from author_geo import compile_plan,fingerprint
from author_controls import build
from order_controls import CASES,compare


class H9(unittest.TestCase):
    def test_control_profiles(self):
        folder=Path(__file__).resolve().parent
        h8=folder.parent/"h8_factory"/"AUTHOR-GEOGRAPHY.json"
        controls=build(h8.read_bytes())["controls"]
        self.assertEqual(controls["greater:oblast"]["cny_to_stt"],[0,0])
        self.assertEqual(controls["greater:hromada"]["cny_to_stt"],[0,1])
        self.assertEqual(controls["kharkiv:oblast"]["city_to_cny"],[0])
        self.assertTrue(all(r["stt_plus_60_native"] is None and r["native_accepted"] is False for r in controls.values()))

    def test_plan_malformed_or_rehashed(self):
        spec={"edition":"control","cty_sha256":"a"*64,"city_ids":["a","b","c"],
              "cny_for_city":{"a":"l","b":"m","c":"l"},"stt_for_cny":{"l":"q","m":"q"}}
        data={"a","b","c","l","m","q","r"}
        pin=fingerprint(spec)
        self.assertEqual(compile_plan(spec,approved_plan=pin,known_ids=data)["city_to_cny"],[0,1,0])
        bad=deepcopy(spec);bad["stt_for_cny"]["m"]="r"
        with self.assertRaisesRegex(ValueError,"unapproved"):
            compile_plan(bad,approved_plan=pin,known_ids=data)
        with self.assertRaisesRegex(ValueError,"noncontiguous"):
            compile_plan(bad,approved_plan=fingerprint(bad),known_ids=data)
        bad["stt_for_cny"]["m"]="unknown"
        with self.assertRaisesRegex(ValueError,"unreviewed"):
            compile_plan(bad,approved_plan=fingerprint(bad),known_ids=data)

    def test_rank_witnesses(self):
        self.assertEqual([compare(*case)["relative_order_preserved"] for case in CASES.values()],
                         [True,False,False])

    def test_stage_limits(self):
        s=json.loads(Path(__file__).with_name("NATIVE-STAGES.json").read_bytes())
        self.assertEqual(s["stt_plus_60"]["required_for_first_open"],"UNKNOWN")
        self.assertEqual(s["stt_plus_60"]["safe_to_omit_for_first_open"],"UNKNOWN")


if __name__=="__main__":unittest.main()
