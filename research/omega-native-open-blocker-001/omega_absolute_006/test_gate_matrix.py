import unittest
from capture_check import BASE
from gate_matrix import evaluate


class MatrixTests(unittest.TestCase):
    def test_all_15_tracked_without_closure(self):
        result = evaluate()
        self.assertEqual(result["confirmed_gates"], 0)
        self.assertEqual(len(result["gates"]), 15)
        self.assertEqual(result["release"], "NO_GO")
        self.assertFalse(result["iso_created"])
        self.assertEqual(result["gates"][12]["unresolved_dependencies"], [8, 12])

    def test_partial_capture_does_not_close_system_or_media_gate(self):
        for scope in ("synthetic_control_only", "pending_evidence", "requires_independent_review"):
            r = evaluate([{"base": BASE, "stage": "benelux_mp0", "state": scope}])
            self.assertEqual(r["gates"][1]["status"], "pending_evidence")
            self.assertEqual(r["gates"][1]["supporting_capture"], scope)

    def test_direct_call_rejects_unrecognized_or_duplicate_stage(self):
        rom = {"base": BASE, "stage": "rom_file", "state": "pending_evidence"}
        for reports in ([dict(rom, stage="unknown")],
                        [dict(rom, state="independently_confirmed")], [rom, rom]):
            with self.assertRaises(ValueError):
                evaluate(reports)

    def test_operator_rom_claim_requires_review_and_does_not_unlock_media(self):
        r = evaluate([{"base": BASE, "stage": "rom_file", "state": "requires_independent_review"}])
        self.assertEqual(r["gates"][0]["status"], "requires_independent_review")
        self.assertEqual(r["gates"][1]["unresolved_dependencies"], [1])


if __name__ == "__main__":
    unittest.main()
