import io
import json
import os
from pathlib import Path
import struct
import unittest
import zipfile
import zlib

from build_metadata import build
from regional_metadata import abc_fragments, logical_fields
from zone_modes import plan_names


def independent_logical(blob):
    if not blob.startswith(b"zip\x01"):
        return blob
    page = int.from_bytes(blob[4:8], "little")
    size = int.from_bytes(blob[8:12], "little")
    n = (size + page - 1) // page
    offsets = [int.from_bytes(blob[16+4*i:20+4*i], "little") for i in range(n+1)]
    assert offsets[0] == 16 + 4 * (n+1) and offsets[-1] == len(blob)
    chunks = []
    for i, (begin, end) in enumerate(zip(offsets, offsets[1:])):
        expected = min(page, size - i*page)
        packed = blob[begin:end]
        raw = packed if len(packed) == expected else zlib.decompress(packed)
        assert len(raw) == expected
        chunks.append(raw)
    return b"".join(chunks)


class DerivationTests(unittest.TestCase):
    def test_rl_extent_and_body(self):
        data = bytes(84) + struct.pack("<HII", 21, 2, 0) + b"x" * 122
        out, proof = logical_fields("RL", data)
        self.assertEqual(out[:90], data[:90])
        self.assertEqual(out[94:], data[94:])
        self.assertEqual(int.from_bytes(out[90:94], "little"), len(data))
        self.assertEqual(proof[-1]["value"], len(data))
        self.assertEqual(logical_fields("RL", out)[0], out)
        for wrong in (data[:-1], data[:86] + b"\x01" + data[87:],
                      data[:90] + b"\x01" + data[91:]):
            with self.assertRaises(ValueError):
                logical_fields("RL", wrong)

    def test_cty_id_and_cross_ref_not_generated(self):
        rows = bytearray(356)
        rows[4:6] = b"\x15\x00"
        rows[182:184] = b"\x0c\x00"
        raw = bytes(84) + struct.pack("<HII", 3, 2, 450) + rows
        out, _ = logical_fields("CTY", raw)
        self.assertEqual([i for i,(a,b) in enumerate(zip(raw,out)) if a != b], [272])
        self.assertEqual(out[272], 1)

    def test_abc_fragments_not_full_header(self):
        self.assertEqual(abc_fragments(b"BAC", trailing_byte=0x7e),
                         (b"\x1c\x00\x04\x00\x00\x00\x04\x00\x00\x00", b"BAC~"))
        for entries, marker in ((b"AA", 1), (b"A\0", 1), (b"A", 65), (b"A", 256),
                                (b"A", True), (b"", 60)):
            with self.assertRaises(ValueError):
                abc_fragments(entries, trailing_byte=marker)

    def test_zone_plan_no_partial_tail_or_mg0(self):
        tail = bytes(b"1"*50)
        self.assertEqual(plan_names("lab", tail, slots=(18,20)), {18:"LABZ.ASC",20:"LABZ.CT"})
        self.assertEqual(plan_names("lab", tail[:18]+b"4"+tail[19:], slots=(18,20)),
                         {18:"LAB.ASC",20:"LABZ.CT"})
        for bad in (tail[:-1], tail+b"1", tail[:-1]+b"x", tail[:-1]+b"9", tail[:20]+b"2"+tail[21:]):
            with self.assertRaises(ValueError):
                plan_names("lab", bad, slots=(18,20))
        with self.assertRaises(ValueError):
            plan_names("lab", tail, slots=(39,))

    @unittest.skipUnless(os.environ.get("H6_INPUT"), "needs two reviewed H5 archives")
    def test_pinned_real_profiles_and_rejections(self):
        names = {"kharkiv": "H5-KHARKIV", "greater": "H5-KHARKIV-PISOCHYN"}
        for key, stem in names.items():
            source = (Path(os.environ["H6_INPUT"]) / (stem + ".NON_DRIVABLE.zip")).read_bytes()
            actual = build(key, source)
            self.assertEqual(actual, build(key, source))
            with zipfile.ZipFile(io.BytesIO(actual)) as new, zipfile.ZipFile(io.BytesIO(source)) as old:
                manifest = json.loads(new.read("H6-MANIFEST.json"))
                self.assertEqual((manifest["release"], manifest["native_accepted"]), ("NO_GO", False))
                self.assertEqual(len(manifest["stock_catalog_coverage"]), 23)
                self.assertEqual(len(manifest["resources"]), 9 if key == "kharkiv" else 3)
                changes = []
                for res, row in manifest["resources"].items():
                    a = independent_logical(old.read(row["path"]))
                    b = independent_logical(new.read(row["path"]))
                    self.assertEqual(len(a), len(b))
                    places = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
                    if places:
                        changes.append((res, places))
                self.assertEqual(changes, [("RL", [90,91,92])] if key == "kharkiv" else [("CTY",[272])])
            with self.assertRaises(ValueError):
                build("greater" if key == "kharkiv" else "kharkiv", source)
            with self.assertRaises(ValueError):
                build(key, source[:-1] + bytes((source[-1] ^ 1,)))


if __name__ == "__main__":
    unittest.main()
