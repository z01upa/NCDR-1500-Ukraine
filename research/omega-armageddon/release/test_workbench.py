from hashlib import sha256
from pathlib import Path
import tempfile
from subprocess import CalledProcessError
import unittest

from workbench import ROOT, compile_labs, verify_manifest, verify_build, checksum

class TestWorkbench(unittest.TestCase):
    def test_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            data = b"lab"
            (p/"input.txt").write_bytes(data)
            receipt = p/"SHA256SUMS"
            row = sha256(data).hexdigest()+"  input.txt\n"
            receipt.write_text(row)
            self.assertEqual(verify_manifest(p), 1)
            for bad in [row+row, row.replace("input.txt","../input.txt"), row.replace("input.txt","SHA256SUMS")]:
                receipt.write_text(bad)
                with self.assertRaises(ValueError):
                    verify_manifest(p)
            receipt.write_text(row)
            (p/"unlisted").touch()
            with self.assertRaises(ValueError):
                verify_manifest(p)

    def test_bad_input_cannot_publish(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            primary=p/"bad.json"
            primary.write_text("{}")
            with self.assertRaises(CalledProcessError):
                compile_labs(ROOT,ROOT/"factory"/"smoke.osm",ROOT/"fea"/"sample.geojson",primary,p/"no-output")
            self.assertFalse((p/"no-output").exists())

    def test_verify_build_rejects_forged_receipt_and_inventory(self):
        import json
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/"output"
            args = (ROOT, ROOT/"factory"/"smoke.osm", ROOT/"fea"/"sample.geojson",
                    ROOT/"pdx"/"sample.json", p)
            receipt = compile_labs(*args)
            self.assertEqual(verify_build(*args), receipt)
            (p/"unlisted").mkdir()
            with self.assertRaisesRegex(ValueError, "differs"):
                verify_build(*args)
            (p/"unlisted").rmdir()
            (p/"dangling").symlink_to("missing")
            with self.assertRaisesRegex(ValueError, "symlink"):
                verify_build(*args)
            (p/"dangling").unlink()
            self.assertEqual(verify_build(*args), receipt)
            target = p/"Geometry.NON_DRIVABLE.fealab"
            target.write_bytes(target.read_bytes()+b"extra")
            receipt["output_sha256"][target.name] = checksum(target)
            (p/"WORKBENCH.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
            with self.assertRaisesRegex(ValueError, "differs"):
                verify_build(*args)
