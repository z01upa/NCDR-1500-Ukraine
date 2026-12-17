import copy
import json
from pathlib import Path
import unittest

from matrix_delta import generate

ROOT = Path(__file__).resolve().parents[1]
GAPS = json.loads((ROOT / 'release/GAPS.json').read_bytes())
EVIDENCE = json.loads((ROOT / 'integration/EVIDENCE.json').read_bytes())

class Tests(unittest.TestCase):
    def test_consistent_provenance_and_status(self):
        r = generate(GAPS, EVIDENCE)
        self.assertEqual(r, json.loads((ROOT / 'integration/MATRIX-DELTA.json').read_bytes()))
        self.assertEqual(r['current']['types_with_detached_material'], 9)
        self.assertEqual(r['current']['native'], 0)
        self.assertEqual(r['native_gates_closed_this_cycle'], 0)

    def test_reject_forged_promotion_or_mixed_revision(self):
        for key, value in [('base_mp0_sha256', '0'*64), ('mountable', True), ('release', 'GO'),
                           ('native_accepted', 1), ('new_detached_types', ['FEA'])]:
            with self.subTest(key=key):
                wrong = copy.deepcopy(EVIDENCE)
                wrong[key]=value
                with self.assertRaises(ValueError):
                    generate(GAPS, wrong)
