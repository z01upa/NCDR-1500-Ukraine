from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
import final_lab as f


class Integration(TestCase):
    def test_real_detached_runs_rebuild_expected_finite_outputs(self):
        canonical_before_after = {"resources": 8, "s8_rows": 0, "active": False}
        sources = {"osm":f.ROOT/"factory"/"smoke.osm",
                   "graphics":f.ROOT/"fea"/"sample.geojson", "pois":f.ROOT/"pdx"/"sample.json"}
        with patch.object(f, "canonical", return_value=canonical_before_after) as canonical:
            proof = f.reproduce(Path("."), sources, {k:f.checksum(v) for k,v in sources.items()})
        self.assertEqual(canonical.call_count, 2)
        self.assertEqual(proof["independent_clean_builds"], 2)
        self.assertEqual(set(proof["matched_outputs"]), f.OUTPUT)
        self.assertEqual(proof["release"], "NO_GO")
        self.assertFalse(proof["cross_resource_bound"])

    def test_canonical_cannot_be_supplied_by_caller_with_new_digest(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "RECEIPT.json").write_text('{"release":"GO"}')
            with self.assertRaisesRegex(ValueError, 'canonical profile inventory or receipt'):
                f.canonical(root)

    def test_reject_unknown_fields_and_bad_pins_before_compile(self):
        from hashlib import sha256
        source = f.ROOT/"factory"/"smoke.osm"
        keys = dict.fromkeys(f.INPUT, source)
        hashes = dict.fromkeys(f.INPUT, sha256(b"wrong").hexdigest())
        with patch.object(f, "canonical", return_value={}), patch.object(f, "compile_labs") as compiler:
            with self.assertRaisesRegex(ValueError, 'source pin differs'):
                f.reproduce(Path("."), keys, hashes)
            with self.assertRaisesRegex(ValueError, 'independent SHA-256'):
                f.reproduce(Path("."), keys, dict(hashes,native=True))
            compiler.assert_not_called()

    def test_reject_duplicate_manifest_rows(self):
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            f.json_unique(b'{"osm":0,"osm":1}')

    def test_report_cannot_modify_canonical_custody(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            canonical = root / "canonical"
            canonical.mkdir()
            alias = root / "alias"
            alias.symlink_to(canonical, target_is_directory=True)
            for report in (canonical / "added.json", alias / "added.json"):
                with self.assertRaisesRegex(ValueError, "read-only canonical"):
                    f.report_path(canonical, report)
            self.assertFalse(list(canonical.iterdir()))
