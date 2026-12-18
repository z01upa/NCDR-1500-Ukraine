"""Independent gate tests on solely synthetic H23-shape data (not stock)."""
from copy import deepcopy
import io
import struct
import unittest
from unittest.mock import patch
import zipfile

import detached_transaction as gate


def labzip(files, manifest):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("H23-MANIFEST.json", gate.canon(manifest))
        for name, content in sorted(files.items()):
            z.writestr(name, content)
    return out.getvalue()


class GateTests(unittest.TestCase):
    def setUp(self):
        mp0 = b"(*$SIEMENS&^)NO_GO" + b"synthetic graph"
        rd = bytes(84) + struct.pack("<HII", 4, 3, 94 + 60 * 3) + b"".join(
            struct.pack("<I56x", c) for c in (1, 0, 1))
        g, r = gate.sha(mp0), gate.sha(rd)
        files = {k: k.encode() for k in gate.H23_RESOURCES}
        files.update(MP0=mp0, RD=rd)
        manifest = {
            "release": "NO_GO", "drivable": False, "native_accepted": False, "iso_created": False,
            "mp0_plus64_unchanged": True,
            "resources": {k: {"name": k, "physical_bytes": len(v), "physical_sha256": gate.sha(v)}
                          for k, v in files.items()},
        }
        self.archive = labzip(files, manifest)
        self.typed = {
            "schema": "h23-typed-rd-occurrence-v1", "release": "NO_GO", "native_accepted": False,
            "graph_sha256": g, "rd_sha256": r, "records": {
                "a" * 64: [0, 1, [["S5_EDGE", 3, 24], ["S5_EDGE", 4, 2]]],
                "b" * 64: [0, 1, [["S5_EDGE", 3, 25]]],
                "c" * 64: [1, 0, [["S5_EDGE", 3, 7]]],
                "d" * 64: [1, 2, [["S5_EDGE", 4, 8]]],
            },
        }
        mock = patch.multiple(gate, ZIP_SHA=gate.sha(self.archive), GRAPH_SHA=g, RD_SHA=r,
                              TYPED_SHA=gate.sha(gate.canon(self.typed)), RDS=3)
        mock.start()
        self.addCleanup(mock.stop)
        self.chosen = {3: struct.pack("<HBIHBI", 24, 0, 1, 25, 0, 1),
                       4: struct.pack("<HBI", 2, 0, 1)}

    def stage(self, data=None):
        return gate.build(self.archive, self.typed, self.chosen if data is None else data, selected_rd=[1])

    def test_deterministic_and_all_copies(self):
        a = self.stage()
        self.assertEqual(gate.canon(a), gate.canon(self.stage(dict(reversed(list(self.chosen.items()))))))
        self.assertEqual(gate.verify(a, self.archive, self.typed)["two_copy_occurrences"], 1)
        self.assertEqual(a["receipt"]["physical_s5_refs"], 3)
        self.assertEqual(a["receipt"]["new_stock_resources"], 0)

    def test_reject_missing_and_stale_or_wrong_rd(self):
        with self.assertRaisesRegex(ValueError, "missing or extra"):
            self.stage({3: self.chosen[3]})
        with self.assertRaisesRegex(ValueError, "exact RD/S5"):
            self.stage({**self.chosen, 4: struct.pack("<HBI", 2, 0, 0)})
        with self.assertRaisesRegex(ValueError, "unexpected S7"):
            self.stage({**self.chosen, 4: struct.pack("<HBI", 2, 1, 1)})

    def test_reject_equal_width_cross_city_and_order(self):
        with self.assertRaisesRegex(ValueError, "exact RD/S5"):
            self.stage({**self.chosen, 3: struct.pack("<HBIHBI", 7, 0, 0, 25, 0, 1)})
        with self.assertRaisesRegex(ValueError, "noncanonical S7 row"):
            self.stage({**self.chosen, 3: self.chosen[3][7:] + self.chosen[3][:7]})

    def test_stale_h23_or_typed_provenance(self):
        with self.assertRaisesRegex(ValueError, "not the canonical"):
            gate.build(self.archive + b"archive comment mutation", self.typed, self.chosen, selected_rd=[1])
        stale = deepcopy(self.typed)
        stale["records"]["a" * 64][2][1][-1] = 3
        with self.assertRaisesRegex(ValueError, "proof digest"):
            gate.build(self.archive, stale, self.chosen, selected_rd=[1])

    def test_reject_scope_promotion_and_payload_smuggling(self):
        for k in ("native_session_observed", "iso_created", "s8_emitted", "il_emitted"):
            bad = self.stage()
            bad["receipt"][k] = True
            with self.assertRaisesRegex(ValueError, "integrity/claims"):
                gate.verify(bad, self.archive, self.typed)
        bad = self.stage()
        bad["S8"] = []
        with self.assertRaisesRegex(ValueError, "entries"):
            gate.verify(bad, self.archive, self.typed)

    def test_reject_compiler_metadata_differences(self):
        v = {"schema": "h25-author-s7-detached-v1", "release": "NO_GO", "native_accepted": False,
             "installable": False, "graph_sha256": gate.GRAPH_SHA, "rd_sha256": gate.RD_SHA,
             "typed_manifest_sha256": gate.TYPED_SHA, "rd_filter": [1], "order": "parcel,S5,RD",
             "occurrences": 2, "multi_copy_occurrences": 1, "physical_rows": 3,
             "parcels": [{"parcel": k, "rows": len(w) // 7, "wire_hex": w.hex(), "wire_sha256": gate.sha(w)}
                         for k, w in sorted(self.chosen.items())]}
        self.assertEqual(gate.compiled_view(v), (self.chosen, [1], [2, 1, 3]))
        bad = deepcopy(v)
        bad["parcels"][0]["wire_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "checksum/count"):
            gate.compiled_view(bad)
        bad = deepcopy(v)
        bad["native_accepted"] = True
        with self.assertRaisesRegex(ValueError, "provenance/scope"):
            gate.compiled_view(bad)

    def test_readback_binary_boundaries_and_duplicate_fields(self):
        for invalid in (b"", b"\x00" * 6, struct.pack("<HBI", 4096, 0, 0), struct.pack("<HBI", 0, 0, 3)):
            with self.assertRaises(ValueError):
                gate.read_rows(invalid)
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            gate.parse('{"a": 1, "a": 2}')
        for invalid in ({"01": "0000"}, {"0": "00 00"}, {"1": "ABCD"}, {"1048576": "0010"}):
            with self.assertRaises(ValueError):
                gate.payloads(invalid)


if __name__ == "__main__":
    unittest.main()
