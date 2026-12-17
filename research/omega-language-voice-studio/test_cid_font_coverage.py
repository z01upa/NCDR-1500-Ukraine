import unittest
from cid_assets import author_font, export_bdf, import_bdf
from cid_font_coverage import bilingual_font, measure

class GlyphControl(unittest.TestCase):
    def test_legacy_untouched(self):
        base, new = author_font(), bilingual_font()
        self.assertEqual(base["glyphs"], {c:new["glyphs"][c] for c in base["glyphs"]})
        self.assertEqual(new, import_bdf(export_bdf(new)))
        self.assertEqual(new["glyphs"]["A"],new["glyphs"]["А"])
        self.assertTrue(all(chr(i) in new["glyphs"] for i in range(32,127)))

    def test_width_both_alphabets(self):
        self.assertTrue(measure("Київ[br:]Kyiv",width_px=24,height_px=18)["fits_supplied_lab_box"])
        self.assertFalse(measure("Київ[br:]Kyiv",width_px=23,height_px=18)["fits_supplied_lab_box"])
        self.assertFalse(measure("Київ[br:]Kyiv",width_px=24,height_px=17)["fits_supplied_lab_box"])

    def test_dynamic(self):
        d = measure("До %d м[br:]%s 100%%",width_px=120,height_px=18)
        self.assertEqual(d["dynamic_placeholders"],["%d","%s"])
        self.assertEqual(d["line_advances_px"],[30,30])
        self.assertIsNone(d["fits_supplied_lab_box"])

    def test_unmapped(self):
        d = measure("Є Ґ Ї 🚗")
        self.assertEqual(d["missing_codepoints"],{"U+1F697":1})
        self.assertEqual(measure("і\u0308")["line_advances_px"],[6])

if __name__ == "__main__":
    unittest.main()
