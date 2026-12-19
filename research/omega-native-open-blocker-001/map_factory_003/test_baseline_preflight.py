import json
import os
from pathlib import Path
import tempfile
import unittest

from baseline_preflight import DECLARED, MP0, audit

FIXTURE = Path(os.environ.get("MF002_DIR", "../map_factory_002"))
MANIFEST = FIXTURE / "H26-MAP-FACTORY-002-MANIFEST.json"
BINARY = FIXTURE / "H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab"


class BaselineControls(unittest.TestCase):
    def test_published_input_and_absence_distinction(self):
        proof = audit(MANIFEST, BINARY)
        self.assertEqual(proof["release"], "NO_GO")
        self.assertEqual(len(proof["resources"]), 23)
        self.assertEqual(proof["resources"]["MP0"]["sha256"], MP0)
        self.assertEqual(sum(r["status"] == "bytes_verified" for r in proof["resources"].values()), 1)
        self.assertEqual(sum(r["status"] == "declared_only" for r in proof["resources"].values()), len(DECLARED) - 1)
        self.assertEqual(proof["resources"]["ZONE.CFG"]["status"], "absent_from_baseline_manifest")
        self.assertEqual(set(proof["native_stages"].values()), {"not_evaluated_by_this_preflight"})

    def test_modified_mp0(self):
        with tempfile.TemporaryDirectory() as d:
            changed = Path(d) / "MP0"
            b = bytearray(BINARY.read_bytes())
            b[-1] ^= 1
            changed.write_bytes(b)
            with self.assertRaisesRegex(ValueError, "metric MP0"):
                audit(MANIFEST, changed)

    def test_forged_native_flag(self):
        with tempfile.TemporaryDirectory() as d:
            edited = Path(d) / "manifest.json"
            m = json.loads(MANIFEST.read_bytes())
            m["native_accepted"] = True
            edited.write_text(json.dumps(m), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "pinned MF002 manifest"):
                audit(edited, BINARY)

    def test_incomplete_transaction_not_promoted(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(FileNotFoundError):
                audit(MANIFEST, BINARY, Path(d))


if __name__ == "__main__":
    unittest.main()
