"""Synthetic *observer format* and private frozen reference tests, not CE replies."""
from copy import deepcopy
import os
from pathlib import Path
import struct
import unittest

import rom_probe_observation as tool

REF = (bytes(range(64)), b"eleven.byte", b"")
NONCE = "71d2a19e63ce51b9"
BOOT_ID = "fixture-cold-001"
EXE_SHA = "a" * 64
U = tool.UNSET


def structured(reference=REF):
    hdr = {
        "magic": 0x37304D4F, "version": 1, "frame_size": 352,
        "nonce_hi": int(NONCE[:8], 16), "nonce_lo": int(NONCE[8:], 16),
        "phase": 14, "first_fault": 0, "attributes": 0x47, "attributes_error": 0,
        "handle": 5, "open_error": 0, "file_size": tool.FILE_SIZE, "size_error": 0,
        "close_success": 1, "close_error": 0, "missing_handle": U, "missing_error": 2,
        "missing_close_success": U, "missing_close_error": U,
    }
    samples = []
    for offs, ref in zip(tool.OFFSETS, reference, strict=True):
        samples.append([offs, 64, offs, 0, 1, len(ref), 0, ref.ljust(64, b"\xa5")])
    return hdr, samples


def unobserved(sample):
    sample[2:7] = [U] * 5
    sample[7] = b"\xa5" * 64


def frame(rows):
    h, samples = rows
    return struct.pack("<19I", *(h[k] for k in tool.FRAME_FIELDS)) + b"".join(
        struct.pack("<7I64s", *s) for s in samples)


def bundle(data, *, scope="synthetic", w32a=False, boot=BOOT_ID,
           nonce=NONCE, rewrite=None):
    lines = [
        b"THIS IS A SYNTHETIC FORMATTING TEST; NO GUEST BOOTED",
        f"MF7-COLD {boot} {tool.ROM}".encode(),
    ]
    if w32a:
        lines.append(f"MF7-W32A {boot} W32A 63 20".encode())
    lines.extend((
        f"MF7-LAUNCH {boot} {nonce} 103 107 {EXE_SHA}".encode(),
        f"MF7-FRAME {boot} {nonce} 103 107 {tool.dig(data)}".encode(),
    ))
    if rewrite:
        lines = rewrite(lines)
    log = b"\n".join(lines) + b"\n"
    return {"schema": tool.WRAP, "base": tool.BASE, "scope": scope,
            "boot_id": boot, "nonce": nonce, "rom_sha256": tool.ROM,
            "snapshot_sha256": tool.dig(data), "raw_log_sha256": tool.dig(log),
            "probe_image_sha256": EXE_SHA}, log, data


class SyntheticObserverTests(unittest.TestCase):
    def valid(self, rows=None, **kw):
        return tool.assess(*bundle(frame(rows or structured()), **kw), REF)

    def test_read_slices_close_and_missing_path(self):
        x = self.valid()
        self.assertEqual((x["state"], x["release"]), ("synthetic_control_only", "NO_GO"))
        self.assertTrue(x["app_contract_and_bytes_match"])
        self.assertFalse(x["accepted_gate_01"])
        self.assertFalse(x["authenticated_native_session"])
        self.assertEqual(x["first_unmet_probe_step"], None)
        self.assertEqual([o["actual"] for o in x["observations"]], [64, 11, 0])
        self.assertEqual(x["recorded_errors"]["missing_error"], 2)

    def test_host_and_guest_claim_are_never_promoted(self):
        for scope, reg, expect in (
            ("host_only", False, "offline_control_only"),
            ("operator_claimed_stock_guest", False, "pending_live_dispatch_evidence"),
            ("operator_claimed_stock_guest", True, "requires_independent_review"),
        ):
            with self.subTest(scope=scope, reg=reg):
                x = self.valid(scope=scope, w32a=reg)
                self.assertEqual((x["state"], x["operator_claimed_w32a_marker"]), (expect, reg))
                self.assertFalse(x["accepted_gate_01"] or x["authenticated_native_session"])

    def test_non_guest_cannot_claim_w32a(self):
        with self.assertRaisesRegex(ValueError, "non-guest"):
            self.valid(w32a=True)

    def test_unrelated_boot_process_thread_or_nonce_refused(self):
        variations = (
            (BOOT_ID, b"fixture-cold-999"),
            (b"103 107", b"103 108"), (b"103 107", b"104 107"),
            (NONCE, b"a23456789abcdef1"), (EXE_SHA, b"b"*64),
        )
        for needle, value in variations:
            with self.subTest(needle=needle):
                needle = needle.encode() if isinstance(needle, str) else needle
                def rewrite(lines):
                    i = -2 if needle == EXE_SHA.encode() else -1
                    lines[i] = lines[i].replace(needle, value)
                    return lines
                with self.assertRaisesRegex(ValueError, "different boot"):
                    self.valid(rewrite=rewrite)
        with self.assertRaisesRegex(ValueError, "snapshot nonce"):
            self.valid(nonce="0123456789abcdef")

    def test_duplicate_or_reordered_observation_and_tamper(self):
        for rewrite in (lambda lines: lines + lines[-1:],
                        lambda lines: lines[:-2] + lines[-2:][::-1],
                        lambda lines: lines[:-1]):
            with self.assertRaisesRegex(ValueError, "out-of-order"):
                self.valid(rewrite=rewrite)
        meta, log, data = bundle(frame(structured()))
        with self.assertRaisesRegex(ValueError, "artifact SHA"):
            tool.assess(meta, log + b"later content", data, REF)
        with self.assertRaisesRegex(ValueError, "artifact SHA"):
            tool.assess(meta, log, bytes([data[0] ^ 1]) + data[1:], REF)

    def test_shifted_same_byte_count_is_not_matching_data(self):
        h, s = structured()
        s[0][7] = s[0][7][1:] + s[0][7][:1]
        x = self.valid((h, s))
        self.assertEqual((x["first_unmet_probe_step"], x["first_mismatching_byte_control"]),
                         ("read_head", "read_head"))
        self.assertFalse(x["app_contract_and_bytes_match"])
        self.assertEqual(x["state"], "pending_probe_evidence")

    def test_declared_wrong_size_and_unrecognized_movement_refused(self):
        h, s = structured()
        s[-1][0] += 1
        with self.assertRaisesRegex(ValueError, "seek offsets"):
            self.valid((h, s))
        h, s = structured()
        h["frame_size"] += 1
        with self.assertRaisesRegex(ValueError, "snapshot format"):
            self.valid((h, s))
        with self.assertRaisesRegex(ValueError, "snapshot size"):
            tool.assess(*bundle(frame(structured()) + b"\0"), REF)

    def test_app_boundary_retains_failure_and_cleanup(self):
        h, s = structured()
        h.update(first_fault=7, missing_error=U)
        s[1][2:4] = [U, 6]  # synthetic serialized seek failure, not a guest fixture
        s[1][4:] = [U, U, U, b"\xa5" * 64]
        unobserved(s[2])
        x = self.valid((h, s))
        self.assertEqual(x["first_unmet_probe_step"], "seek_tail")
        self.assertEqual(x["cleanup"], {"rom_close_attempted": True, "rom_close_succeeded": True})
        self.assertEqual(x["confirmed_call_prefix"][-1], "read_head")

    def test_file_not_rom_and_missing_witness_isnt_a_live_handle(self):
        h, s = structured()
        h.update(first_fault=2, attributes=7, handle=U, open_error=U,
                 file_size=U, size_error=U, close_success=U, close_error=U, missing_error=U)
        for s0 in s:
            unobserved(s0)
        self.assertEqual(self.valid((h, s))["first_unmet_probe_step"], "rom_path_attributes")
        h, s = structured()
        h.update(first_fault=12, missing_handle=9, missing_error=0,
                 missing_close_success=1, missing_close_error=0)
        self.assertEqual(self.valid((h, s))["first_unmet_probe_step"], "missing_path_open")
        h["missing_close_error"] = U
        with self.assertRaisesRegex(ValueError, "offered for cleanup"):
            self.valid((h, s))

    def test_forged_completed_snapshot_cannot_skip_close_or_eof(self):
        h, s = structured()
        h["close_error"] = U
        with self.assertRaisesRegex(ValueError, "finished snapshot contradicts"):
            self.valid((h, s))
        h, s = structured()
        s[2][5] = 1
        with self.assertRaisesRegex(ValueError, "finished snapshot contradicts"):
            self.valid((h, s))
        h, s = structured()
        s[2][5] = 65
        with self.assertRaisesRegex(ValueError, "impossible recorded"):
            self.valid((h, s))

    def test_partial_head_and_future_observation(self):
        h, s = structured()
        h.update(phase=7, close_success=U, close_error=U, missing_error=U)
        unobserved(s[1]); unobserved(s[2])
        x = self.valid((h, s))
        self.assertEqual((x["first_unmet_probe_step"], x["observation_complete"]), ("seek_tail", False))
        self.assertEqual(x["observations"][0]["actual"], 64)
        h["missing_error"] = 2
        with self.assertRaisesRegex(ValueError, "later API reported"):
            self.valid((h, s))

    def test_repeated_json_field_excluded(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            tool.load_json(b'{"scope":"synthetic","scope":"host_only"}')


@unittest.skipUnless("MF007_ROM_REFERENCE_INPUTS" in os.environ, "requires lawful local 006 inputs")
class PinnedHostInputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import json
        cls.paths = [Path(p) for p in json.loads(os.environ["MF007_ROM_REFERENCE_INPUTS"])]
        cls.material = [p.read_bytes() for p in cls.paths]

    def test_piece_hashes_and_no_native_claim(self):
        reference = tool.stock_reference(*self.material)
        self.assertEqual([tool.dig(x) for x in reference], [tool.HEAD, tool.TAIL, tool.dig(b"")])
        z = tool.assess(*bundle(frame(structured(reference))), reference)
        self.assertEqual((z["state"], z["release"]), ("synthetic_control_only", "NO_GO"))
        self.assertFalse(z["accepted_gate_01"])

    def test_each_wrong_frozen_input_quarantined(self):
        for i in range(3):
            bad = self.material[:]
            bad[i] = bytes([bad[i][0] ^ 1]) + bad[i][1:]
            with self.subTest(input=i), self.assertRaises(ValueError):
                tool.stock_reference(*bad)


if __name__ == "__main__":
    unittest.main()
