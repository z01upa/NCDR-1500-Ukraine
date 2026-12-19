from pathlib import Path
import tempfile
import unittest

from readiness import BASE, evaluate, sha_file, unique_object


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.art = self.folder / "retained.json"
        self.art.write_text("{}")
        self.packet = {"base": BASE, "supporting": [], "witnesses": []}

    def row(self, kind, scope, session=None):
        return {"kind": kind, "scope": scope, "artifact": self.art.name,
                "sha256": sha_file(self.art), "session": session}

    def check(self):
        return evaluate(self.packet, self.folder)

    def test_empty_is_not_a_pass(self):
        s = self.check()
        self.assertEqual(s["release"], "NO_GO")
        self.assertEqual(len(s["gates"]), 13)
        self.assertTrue(all(g["status"] == "pending_evidence" for g in s["gates"]))

    def test_isolated_header_is_support_only(self):
        self.packet["supporting"] = [self.row("mp0_stock_header", "isolated_stock")]
        self.assertEqual(self.check()["supporting_observations"], ["mp0_stock_header"])
        self.packet["witnesses"] = [self.row("author_live_mp0", "isolated_stock")]
        with self.assertRaisesRegex(ValueError, "scope"):
            self.check()

    def test_mixed_session_rejected(self):
        self.packet["witnesses"] = [self.row("author_live_mp0", "live", "A"),
                                    self.row("author_live_fea", "live", "B")]
        self.assertEqual(self.check()["gates"][2]["status"], "mixed_sessions")

    def test_evidence_does_not_certify_pass(self):
        self.packet["witnesses"] = [self.row("verified_baseline", "offline"),
                                    self.row("reproducible_regression", "offline")]
        s = self.check()
        self.assertEqual(s["gates"][0]["status"], "requires_independent_review")
        self.assertEqual(s["release"], "NO_GO")

    def test_skip_dependencies_refused(self):
        self.packet["witnesses"] = [self.row("mastered_installable_iso", "offline")]
        self.assertEqual(self.check()["gates"][10]["status"], "prior_gate_incomplete")

    def test_mutated_file_rejected(self):
        self.packet["supporting"] = [self.row("byte_compare", "offline")]
        self.art.write_text("[]")
        with self.assertRaisesRegex(ValueError, "mismatch"):
            self.check()

    def test_path_escape_rejected(self):
        row = self.row("byte_compare", "offline")
        row["artifact"] = "../retained.json"
        self.packet["supporting"] = [row]
        with self.assertRaisesRegex(ValueError, "scope"):
            self.check()

    def test_duplicate_keys_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            unique_object([("a", 1), ("a", 2)])


if __name__ == "__main__":
    unittest.main()
