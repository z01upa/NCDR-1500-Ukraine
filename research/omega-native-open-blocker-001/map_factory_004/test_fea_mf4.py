"""Host-only regression tests. The stock runs are distinct executable receipts."""
import struct
import unittest

from fea_mf4 import (TABLE, parse_originals, inspected_catalogue, format_overlay,
                    rom_format_constants, diff_offsets)


def synthetic_directory_fixture():
    # Four tiny mode-3 envelopes with sample bytes for directory arithmetic only.
    # This is never used as an input to the original or native-probe code.
    h = bytearray(TABLE)
    struct.pack_into(">III", h, 88, 4, 3, 2)
    levels = bytearray()
    rest = bytearray()
    start = TABLE + 4*76
    for k, count in enumerate((4,3,2,4)):
        offset = start + len(rest)
        keys = [100+8*k+i for i in range(count)]+[0]*(8-count)
        levels.extend(struct.pack(">19I",0,0,2,2,2,2,1,1,0,count,*keys,offset))
        rest.extend(struct.pack(">IIHIIH", offset+20,3,1,offset+22,0,0))
        rest.extend(b"xy")
    return h+levels+rest


class FEAFormatTests(unittest.TestCase):
    def test_catalogue_aggregates_both_units(self):
        raw=synthetic_directory_fixture()
        s=inspected_catalogue(raw)
        self.assertEqual(s["declared_catalogue_maxima"],[3,2])
        self.assertEqual(s["independent_catalogue_maxima"],[3,2])
        self.assertEqual(s["levels"][-1]["payload_end"],len(raw))
        self.assertEqual(sum(x["declared_feature_rows"] for x in s["levels"]),4)

    def test_mixed_or_unpinned_author_refused(self):
        with self.assertRaisesRegex(ValueError,"exact MF003"):
            format_overlay(bytes(100),bytes())

    def test_wrong_factory_rom_refused(self):
        with self.assertRaisesRegex(ValueError,"addressed ROM"):
            rom_format_constants(b"(*$SIEMENS&^)08")

    def test_catalogue_claim_smaller_than_observed_refused(self):
        raw=synthetic_directory_fixture()
        struct.pack_into(">I",raw,92,2)
        with self.assertRaisesRegex(ValueError,"maxima don't match"):
            inspected_catalogue(raw)

    def test_grid_mismatch_no_implicit_repartition(self):
        raw=synthetic_directory_fixture()
        struct.pack_into(">I",raw,TABLE+24,2)
        with self.assertRaisesRegex(ValueError,"grid dimensions disagree"):
            inspected_catalogue(raw)

    def test_descriptor_wrong_catalogue_extent_refused(self):
        raw=synthetic_directory_fixture()
        struct.pack_into(">I",raw,TABLE+72,TABLE+4*76+1)
        with self.assertRaisesRegex(ValueError,"level extent"):
            inspected_catalogue(raw)

    def test_nonempty_directory_inconsistency_refused(self):
        raw=synthetic_directory_fixture()
        struct.pack_into(">H",raw,TABLE+4*76+8,0)
        with self.assertRaisesRegex(ValueError,"malformed nonempty"):
            inspected_catalogue(raw)

    def test_trailing_bytes_refused(self):
        raw=synthetic_directory_fixture()
        with self.assertRaisesRegex(ValueError,"trailing data"):
            inspected_catalogue(raw+b"\0")

    def test_original_edition_scope(self):
        for tokens in ((),("7190=/not-permitted.iso",),("7184=x","7184=y")):
            with self.subTest(tokens=tokens),self.assertRaises(ValueError):
                parse_originals(tokens)
        self.assertEqual(list(parse_originals(("7184=x",))),["7184"])

    def test_diff_does_not_ignore_file_size(self):
        with self.assertRaisesRegex(ValueError,"file size"):
            diff_offsets(b"x",b"x\0")


if __name__=="__main__":
    unittest.main()
