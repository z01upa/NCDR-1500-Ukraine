from copy import deepcopy
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from capture_check import BASE, ROM, ORIGINAL, assess, unique


class PacketTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        (self.root / "ref").mkdir()
        (self.root / "run").mkdir()
        self.ref, self.run = self.root / "ref", self.root / "run"

    def write(self, folder, name, data):
        (folder / name).write_bytes(data)
        return {"file": name, "sha256": hashlib.sha256(data).hexdigest()}

    def fixture(self, stage="rom_file"):
        rom = stage == "rom_file"
        rules = ROM if rom else ORIGINAL
        path = "\\Windows\\control.txt" if rom else "\\CDROM\\DB\\BNLZ.MP0"
        volume = "ROM" if rom else "volume-1"
        prefix, payload, suffix = b"!offset", b"synthetic readback", b"suffix"
        decoded = b"synthetic decoded data"
        a = self.write(self.run, "read.bin", payload)
        data = {
            "service_created": {"service": "W32A", "methods": 63, "api_set": "set-20"},
            "service_registered": {"service_number": 20, "api_set": "set-20"},
            "media_lock": {"volume": volume},
            "open": {"handle": "live-handle-1", "path": path, "volume": volume},
            "seek": {"handle": "live-handle-1", "offset": len(prefix), "position": len(prefix)},
            "read": {"handle": "live-handle-1", "offset": len(prefix), "requested": len(payload), "received": len(payload), "buffer": "buffer-1", "capture": a},
            "inflate": {"input": a["sha256"], "input_buffer": "buffer-1", "output": self.write(self.run, "out.bin", decoded),
                        "decoded": len(decoded)},
            "close": {"handle": "live-handle-1"},
        }
        events = [{"ordinal": i, "kind": kind, "session": "one.cold.run", "success": True, **data[kind]}
                  for i, (kind, _) in enumerate(rules, start=1)]
        trace = {"base": BASE, "stage": stage, "scope": "synthetic", "session": "one.cold.run",
                 "state": "complete", "events": events,
                 "run_log": self.write(self.run, "trace.log", b"SYNTHETIC TEST ONLY")}
        plan = {"base": BASE, "stage": stage, "path": path, "offset": len(prefix),
                "read_size": len(payload), "reference_offset": len(prefix), "reference": self.write(self.ref, "control.bin", prefix+payload+suffix),
                "decoded_reference": None if rom else self.write(self.ref, "independent.bin", decoded)}
        return trace, plan

    def check(self, trace, plan):
        return assess(trace, self.run, plan, self.ref)

    def test_exact_rom(self):
        self.assertEqual(self.check(*self.fixture())["state"], "synthetic_control_only")

    def test_exact_disc_and_inflate(self):
        self.assertEqual(self.check(*self.fixture("benelux_mp0"))["events_checked"], 6)

    def test_wrong_rom_fixture_cannot_be_relabeled_live(self):
        t, p = self.fixture()
        t["scope"] = "operator_claimed_live"
        with self.assertRaisesRegex(ValueError, "not a pinned ROM-file control"):
            self.check(t, p)

    def test_all_cold_prefixes(self):
        for stage in ("rom_file", "benelux_mp0"):
            trace, plan = self.fixture(stage)
            for n, (kind, _) in enumerate(ROM if stage == "rom_file" else ORIGINAL):
                with self.subTest(stage=stage, n=n):
                    t = dict(trace, events=trace["events"][:n], state="stopped")
                    self.assertEqual(self.check(t, plan)["first_missing_event"], kind)

    def test_mixed_session_and_forged_close(self):
        t, p = self.fixture()
        first = deepcopy(t)
        first["events"][4]["session"] = "different-cold-boot"
        t["events"][-1]["handle"] = "bad"
        for bad in (t, first):
            with self.assertRaises(ValueError):
                self.check(bad, p)

    def test_truncation_and_wrong_seek(self):
        t, p = self.fixture()
        for i, field, value in ((3, "offset", 0), (4, "received", 2), (3, "ordinal", True)):
            tampered = deepcopy(t)
            tampered["events"][i][field] = value
            with self.assertRaises(ValueError):
                self.check(tampered, p)

    def test_same_length_wrong_actual_read(self):
        t, p = self.fixture()
        original = (self.run / "read.bin").read_bytes()
        t["events"][4]["capture"] = self.write(self.run, "wrong.bin", bytes([0])+original[1:])
        with self.assertRaisesRegex(ValueError, "native and reference bytes differ"):
            self.check(t, p)

    def test_wrong_digest_and_decoding(self):
        t, p = self.fixture("benelux_mp0")
        t["events"][-2]["input"] = "f"*64
        with self.assertRaisesRegex(ValueError, "not linked"):
            self.check(t, p)
        t, p = self.fixture()
        (self.run / "read.bin").write_bytes(b"new bytes")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            self.check(t, p)

    def test_reject_fabricated_order_or_identity_fields(self):
        t, p = self.fixture()
        t["events"][1]["api_set"] = "wrong"
        with self.assertRaises(ValueError):
            self.check(t, p)
        t, p = self.fixture()
        t["events"].pop(0)
        with self.assertRaises(ValueError):
            self.check(t, p)

    def test_path_escape(self):
        t, p = self.fixture()
        t["run_log"]["file"] = "../ref/control.bin"
        with self.assertRaises(ValueError):
            self.check(t, p)

    def test_unknown_media_cannot_be_called_pinned(self):
        t, p = self.fixture("benelux_mp0")
        t["scope"] = "operator_claimed_live"
        with self.assertRaisesRegex(ValueError, "not the pinned BeNeLux p80"):
            self.check(t, p)

    def test_hardlink_does_not_count_as_independent_capture(self):
        import os
        t, p = self.fixture()
        source = self.ref / "packed"
        source.write_bytes((self.run / "read.bin").read_bytes())
        (self.run / "read.bin").unlink()
        os.link(source, self.run / "read.bin")
        p["reference"] = {"file": "packed", "sha256": t["events"][4]["capture"]["sha256"]}
        p["reference_offset"] = 0
        with self.assertRaisesRegex(ValueError, "differ or alias"):
            self.check(t, p)

    def test_status_number_and_seek_position(self):
        t, p = self.fixture()
        for i, field, value in ((0, "methods", 63.0), (1, "service_number", 20.0),
                                (2, "handle", "0X000FFFFFFFF"), (2, "handle", "000000"),
                                (3, "position", 0), (4, "success", 1), (4, "requested", 100)):
            bad = deepcopy(t)
            bad["events"][i][field] = value
            with self.assertRaises(ValueError):
                self.check(bad, p)

    def test_duplicate_json_fields(self):
        with self.assertRaises(ValueError):
            unique([("path", None), ("path", None)])
