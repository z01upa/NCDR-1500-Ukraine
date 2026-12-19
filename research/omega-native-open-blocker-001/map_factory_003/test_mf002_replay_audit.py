from pathlib import Path
import tempfile
import unittest

from mf002_replay_audit import (
    MANIFEST, compare, digest, json_data, pretty, regular,
)


class PackageComparisonTests(unittest.TestCase):
    member = "disabled/MP0.lab"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        parent = Path(tmp.name)
        self.roots = tuple(parent / name for name in ("frozen", "A", "B"))
        self.manifest = {"compiler_invocations_fresh_directories": 0, "native_accepted": False}
        for idx, root in enumerate(self.roots):
            (root / "disabled").mkdir(parents=True)
            (root / self.member).write_bytes(b"synthetic off-device control")
            content = dict(self.manifest, compiler_invocations_fresh_directories=2 if idx else 0)
            (root / MANIFEST).write_bytes(pretty(content))
        self.expected = {name: digest(self.roots[0] / name) for name in (self.member, MANIFEST)}

    def audit(self):
        return compare(*self.roots, self.manifest, self.expected)

    def test_valid_only_expected_manifest_delta(self):
        rows = self.audit()
        self.assertEqual(rows[self.member]["frozen_sha256"], rows[self.member]["replay_b_sha256"])
        self.assertNotEqual(rows[MANIFEST]["frozen_sha256"], rows[MANIFEST]["replay_b_sha256"])

    def test_identical_drift_in_both_replays_is_not_reproducibility(self):
        for root in self.roots[1:]:
            (root / self.member).write_bytes(b"same stale bytes")
        with self.assertRaisesRegex(ValueError, "drift"):
            self.audit()

    def test_one_bad_replay(self):
        (self.roots[1] / self.member).write_bytes(b"stale bytes")
        with self.assertRaisesRegex(ValueError, "outputs differ"):
            self.audit()

    def test_replay_directory_alias(self):
        with self.assertRaisesRegex(ValueError, "directory alias"):
            compare(self.roots[0], self.roots[1], self.roots[1], self.manifest, self.expected)

    def test_replay_member_hardlink_is_an_alias(self):
        b = self.roots[2] / self.member
        b.unlink()
        b.hardlink_to(self.roots[1] / self.member)
        with self.assertRaisesRegex(ValueError, "one physical file"):
            self.audit()

    def test_symlink_is_not_a_regular_member(self):
        b = self.roots[2] / self.member
        b.unlink()
        b.symlink_to(self.roots[0] / self.member)
        with self.assertRaisesRegex(ValueError, "non-symlink"):
            self.audit()

    def test_missing_and_unlisted_resource_paths(self):
        (self.roots[1] / self.member).unlink()
        (self.roots[1] / "disabled/unlisted.lab").write_bytes(b"unrelated")
        with self.assertRaisesRegex(ValueError, "unlisted package paths"):
            self.audit()

    def test_empty_unlisted_directory(self):
        (self.roots[2] / "unexpected").mkdir()
        with self.assertRaisesRegex(ValueError, "unlisted package paths"):
            self.audit()

    def test_promotion_claim_not_accepted(self):
        for root in self.roots[1:]:
            (root / MANIFEST).write_bytes(pretty(
                {"compiler_invocations_fresh_directories": 2, "native_accepted": True}))
        with self.assertRaisesRegex(ValueError, "manifest differs"):
            self.audit()

    def test_non_canonical_types_do_not_masquerade_as_false(self):
        for root in self.roots[1:]:
            (root / MANIFEST).write_bytes(pretty(
                {"compiler_invocations_fresh_directories": 2, "native_accepted": 0}))
        with self.assertRaisesRegex(ValueError, "manifest differs"):
            self.audit()

    def test_path_escape_rejected(self):
        for path in ("../MP0", "disabled/../MP0", "/MP0", "disabled//MP0", "disabled\\MP0"):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    regular(self.roots[0], path)

    def test_duplicate_nested_fields_and_nonfinite_json(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            json_data(b'{"record":{"sha":1,"sha":2}}')
        with self.assertRaisesRegex(ValueError, "nonfinite"):
            json_data(b'{"x":NaN}')


if __name__ == "__main__":
    unittest.main()
