"""Host oracle and deterministic report integrity tests; real SH-4 elsewhere."""
import json
from pathlib import Path
import unittest

from stock_ddi_pixels_mf7 import channels, fixtures, ideal_alpha, mixed, rgb565

HERE=Path(__file__).resolve().parent


class IndependentReference(unittest.TestCase):
    def test_all_rgb565_values_roundtrip(self):
        for x in range(0,65536):
            self.assertEqual(rgb565(*channels(x)),x)

    def test_five_exact_coverage_bins(self):
        expect=[0,0,0,14823,14823,14823,14823,31727,31727,31727,31727,46550,46550,46550,46550,65535]
        self.assertEqual([mixed(x,0xffff,0) for x in range(16)],expect)

    def test_plain_linear_oracle_is_wrong(self):
        self.assertNotEqual(mixed(1,0xffff,0),ideal_alpha(1,0xffff,0))
        self.assertNotEqual(mixed(7,0xffff,0),ideal_alpha(7,0xffff,0))

    def test_both_origins_present_in_real_cases(self):
        f=list(fixtures())
        self.assertEqual(f,list(fixtures()))
        self.assertEqual(set(x.word(i,0) for i in range(16) for x in f[:2]),set(range(16)))
        self.assertEqual([x.sx%2 for x in f[:2]],[0,1])
        for x in f:x.bounds()


class ReportScope(unittest.TestCase):
    def data(self,name):
        return json.loads((HERE/name).read_bytes())

    def test_raster_evidence_does_not_claim_live(self):
        d=self.data("STOCK-DDI-PIXELS.json")
        self.assertEqual(sum(x["pixels_changed"] for x in d["alpha_tests"]),584)
        self.assertEqual(sum(x["actual_halfword_stores"] for x in d["alpha_tests"]),584)
        self.assertTrue(d["evidence"]["real_stock_cpu_pixel_writes"])
        self.assertFalse(d["evidence"]["native_atlas_frame"])
        self.assertFalse(d["evidence"]["actual_q2_submit"])

    def test_zero_status_noop_controls_never_claim_pixels(self):
        d=self.data("STOCK-DDI-PIXELS.json")
        self.assertEqual(len(d["alpha_selector_negatives"]),7)
        self.assertTrue(all(x["selector_r0"]==x["pixel_writes"]==0 for x in d["alpha_selector_negatives"].values()))

    def test_stock_fill_pixels_match_but_no_frame(self):
        d=self.data("STOCK-DDI-FILL.json")
        self.assertEqual(sum(x["touched_pixels"] for x in d["cases"].values()),96)
        self.assertFalse(d["real_ddraw_surface"] or d["native_atlas_frame"])

    def test_geometry_command_proof_is_distinct_from_pixel_evidence(self):
        d=self.data("STOCK-GEOMETRY-Q2-COMMANDS.json")
        self.assertEqual(set(d["cases"]),{"BeNeLux","Kharkiv","Pisochyn"})
        self.assertTrue(d["proof"]["native_host_caller_buffer_writes"])
        for x in d["cases"].values():
            self.assertEqual([p["actual_command_payload_bytes"] for p in x["command_runs"]],[10,10])
            self.assertEqual([p["framing_slice"]["prefix_value"] for p in x["command_runs"]],[14,14])
        self.assertFalse(d["proof"]["native_command_submit"] or d["proof"]["real_pixels_on_Q2_path"])


if __name__=="__main__":
    unittest.main()
