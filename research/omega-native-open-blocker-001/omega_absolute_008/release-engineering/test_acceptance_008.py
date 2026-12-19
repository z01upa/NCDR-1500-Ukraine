"""Positive/negative controls on the imported CLI and pinned acceptance contract."""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import acceptance_008 as a


HERE = Path(__file__).resolve().parent
REPO = Path(os.environ["OMEGA008_BASE_REPO"]) if "OMEGA008_BASE_REPO" in os.environ else HERE.parents[3]


class AcceptanceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hypotheses = a.parse((HERE / "HYPOTHESES-008.json").read_bytes())
        cls.receipts = a.checked_receipts(REPO)

    def intro(self):
        return a.make_ledger(copy.deepcopy(self.receipts), copy.deepcopy(self.hypotheses))

    def mutate_receipts(self, receipt, key, value):
        data = copy.deepcopy(self.receipts)
        data[receipt][key] = value
        return data

    def cli(self, command, *extra):
        return subprocess.run([sys.executable, str(HERE / "acceptance_008.py"), command,
                               "--repo", str(REPO), *map(str, extra)],
                              capture_output=True, check=False, timeout=20)

    def test_groups_exact(self):
        d = self.intro()
        pg = {"A": 5, "B": 6, "C": 7, "D": 7, "E": 6}
        self.assertEqual(d["gate_group_sizes"], pg)
        self.assertEqual(set(d["gates"]), {f"{g}{i:02}" for g, n in pg.items() for i in range(1, n + 1)})
        self.assertEqual(set(d["levels"]), {"laboratory", "component", "system", "physical"})

    def test_scoped_passes_not_promoted(self):
        d = self.intro()
        self.assertEqual(d["passed_scoped"], ["B01", "D05"])
        self.assertEqual(d["gates"]["B01"]["evidence_level"], "component")
        self.assertEqual(d["gates"]["D05"]["evidence_level"], "laboratory")
        self.assertFalse(d["native_system_gates_confirmed"] or d["physical_gates_confirmed"])
        self.assertEqual([k for k, row in d["gates"].items() if row["status"] != "not_confirmed"],
                         ["B01", "D05"])

    def test_historical_crosswalk_no_promotion(self):
        d = self.intro()
        self.assertEqual([r["former_gate"] for r in d["historical_crosswalk"]], list(range(1, 18)))
        for row in d["historical_crosswalk"]:
            self.assertTrue(row["not_a_promotion_rule"])
            self.assertEqual(row["former_status"], "not_confirmed")
            self.assertTrue(set(row["related_new_gates"]) <= set(d["gates"]))
        self.assertEqual(d["historical_crosswalk"][8]["related_new_gates"], ["B04", "B05"])

    def test_matrix_held_not_complete(self):
        d = self.intro()["resources"]
        self.assertEqual(set(d), {"MP0", "FEA", "PDX", "RT", "RD", "CTY", "RL", "IOF", "IL", "CT", "CL", "ZONE.CFG"})
        self.assertEqual({k for k, v in d.items() if v["payload_state"] == "missing"}, {"IOF", "IL", "ZONE.CFG"})
        self.assertEqual(d["PDX"]["payload_state"], "bounded_fragment_only")
        self.assertTrue(all(not v["native_accepted"] for v in d.values()))
        self.assertEqual(sum(v["held_artifact"] is not None for v in d.values()), 8)

    def test_bad_positive_primitive_is_rejected(self):
        data = copy.deepcopy(self.receipts)
        data["ddi-fill"]["cases"]["black_over_existing_nonblack"]["guard_bytes_unchanged"] = False
        with self.assertRaisesRegex(ValueError, "primitive scoped"):
            a.make_ledger(data, self.hypotheses)

    def test_bad_negative_primitive_is_rejected(self):
        data = copy.deepcopy(self.receipts)
        data["ddi-alpha"]["alpha_selector_negatives"]["non_16bpp_destination"]["pixel_writes"] = 1
        with self.assertRaisesRegex(ValueError, "primitive scoped"):
            a.make_ledger(data, self.hypotheses)

    def test_single_tree_cannot_claim_determinism(self):
        data = self.mutate_receipts("factory-read", "both_output_trees_compared", False)
        with self.assertRaisesRegex(ValueError, "deterministic regional"):
            a.make_ledger(data, self.hypotheses)

    def test_unbound_receipt_cannot_claim_determinism(self):
        data = self.mutate_receipts("factory-read", "ledger_sha256", "0" * 64)
        with self.assertRaisesRegex(ValueError, "deterministic regional"):
            a.make_ledger(data, self.hypotheses)

    def test_no_hypothesis_to_promote_a_gate(self):
        data = copy.deepcopy(self.hypotheses)
        data["entries"][0]["disposition"] = "supported_in_stated_scope"
        data["entries"][0]["result"] = "Positive offline evidence alone."
        d = a.make_ledger(self.receipts, data)
        self.assertEqual(d["gates"]["A01"]["status"], "not_confirmed")
        self.assertEqual(d["gates"]["A01"]["scoped_evidence_ids"], [])

    def test_wrong_hypothesis_level_and_unknown_reference(self):
        for field, altered in [("level", "system"), ("evidence_ids", ["not-an-evidence"]),
                               ("gate_ids", ["A99"]), ("inputs", [])]:
            with self.subTest(field=field):
                data = copy.deepcopy(self.hypotheses)
                data["entries"][0][field] = altered
                with self.assertRaises(ValueError):
                    a.make_ledger(self.receipts, data)

    def test_hypothesis_duplicates_and_unknown_status(self):
        data = copy.deepcopy(self.hypotheses)
        data["entries"].append(copy.deepcopy(data["entries"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate hypothesis"):
            a.make_ledger(self.receipts, data)
        data = copy.deepcopy(self.hypotheses)
        data["entries"][0]["release"] = "GO"
        with self.assertRaisesRegex(ValueError, "unexpected hypothesis"):
            a.make_ledger(self.receipts, data)
        with self.assertRaisesRegex(ValueError, "duplicate JSON"):
            a.parse(b'{"status":true,"status":false}')

    def test_commit_blob_hash_pin_fails_closed(self):
        with patch.object(a, "BASE", "0" * 40):
            with self.assertRaises(subprocess.CalledProcessError):
                a.checked_receipts(REPO)
        changed = dict(a.OLD)
        changed["ddi-fill"] = (changed["ddi-fill"][0], "0" * 64)
        with patch.object(a, "OLD", changed):
            with self.assertRaisesRegex(ValueError, "receipt hash"):
                a.checked_receipts(REPO)

    def test_cli_snapshot_positive_exact_and_guard_refuses(self):
        first, second = self.cli("snapshot"), self.cli("snapshot")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(first.stdout, second.stdout)
        checked = HERE / "ACCEPTANCE-008.json"
        self.assertEqual(first.stdout, checked.read_bytes())
        result = self.cli("verify", "--ledger", checked)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(a.digest(first.stdout).encode(), result.stdout)
        blocked = self.cli("release-guard", "--ledger", checked)
        self.assertEqual(blocked.returncode, 3, blocked.stderr)
        self.assertIn(b"NO_GO", blocked.stderr)

    def test_cli_forged_gate_or_iso_claim_rejected(self):
        for sub, field, value in [("gates", "A01", {"status": "confirmed"}),
                                  ("media_guard", "builds_iso", True), (None, "status", "GO")]:
            with self.subTest(field=field), tempfile.TemporaryDirectory() as tdir:
                d = self.intro()
                (d if sub is None else d[sub])[field] = value
                path = Path(tdir) / "candidate.json"
                path.write_text(json.dumps(d))
                for cmd in ("verify", "release-guard"):
                    result = self.cli(cmd, "--ledger", path)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(b"differs from the pinned", result.stderr)
                self.assertEqual(list(Path(tdir).iterdir()), [path])


if __name__ == "__main__":
    unittest.main()
