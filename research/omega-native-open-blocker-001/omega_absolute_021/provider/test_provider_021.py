from __future__ import annotations

import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

import provider_rom_receipt_021 as receipt

HERE = Path(__file__).resolve().parent
BASE = Path(os.environ["OMEGA021_BASE"]).resolve()
NONCE = "1020304050607080"
DATA = bytes((37 * i + i // 251 + 11) % 256 for i in range(receipt.BYTES_ROM))
PLAN = {"rom": {"bytes": len(DATA), "sha256": receipt.sha(DATA),
                "probe_windows": [{"sha256": receipt.sha(DATA[:64])}]}}
CANDIDATE_SHA = receipt.sha(b"author host test, not a Windows CE image")
START = receipt.HEAD.size + receipt.BYTES_FRAME


class Provider(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        receipt.fixed_base(BASE)
        cls.lifecycle = receipt.frozen_component(BASE, "lifecycle")
        cls.out = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.out.cleanup)
        cls.probes = []
        for flags in [("-O0",), ("-O2",)]:
            exe = Path(cls.out.name) / flags[0][1:]
            v18 = BASE / receipt.ROOT / "omega_absolute_018" / "provider"
            v19 = BASE / receipt.ROOT / "omega_absolute_019" / "provider"
            subprocess.run([
                os.environ.get("CC", "cc"), "-std=c89", "-pedantic", "-Werror", "-Wall", "-Wextra",
                *flags, "-I", str(v18), "-I", str(v19),
                str(v18 / "provider_stream_018.c"), str(v19 / "provider_capture_019.c"),
                str(HERE / "provider_rom_capture_021.c"), str(HERE / "provider_rom_host_021.c"),
                "-o", str(exe),
            ], check=True, timeout=30)
            cls.probes.append(exe)

    def capsule(self, mode):
        outputs = [subprocess.check_output([str(exe), mode], timeout=5) for exe in self.probes]
        self.assertEqual(outputs[0], outputs[1], "optimization levels produced different observations")
        self.assertEqual(len(outputs[0]), receipt.SIZE)
        return outputs[0]

    def reconcile(self, sample, reference=DATA, nonce=NONCE):
        return receipt.compare_observation(sample, reference, PLAN, nonce, CANDIDATE_SHA,
                                           self.lifecycle.reconcile)

    def test_host_same_numeric_handle_is_new_generation(self):
        sample = self.capsule("reuse")
        self.assertEqual(sample[START:-2], DATA * 2)
        result = self.reconcile(sample)
        self.assertEqual(result["independent_sha256"], [PLAN["rom"]["sha256"]] * 2)
        self.assertEqual(result["bytes_compared_per_generation"], 6663)
        self.assertFalse(result["genuine_oem_session_verified"])
        self.assertFalse(result["w32a_verified"])
        self.assertEqual(result["new_gates_promoted"], [])

    def test_distinct_handle_same_bytes(self):
        result = self.reconcile(self.capsule("distinct-handle"))
        self.assertTrue(result["independent_byte_comparison"])

    def test_transport_tail_changed_leaving_guest_metadata_unchanged(self):
        sample = bytearray(self.capsule("reuse"))
        sample[-3] ^= 0x80
        with self.assertRaisesRegex(ValueError, "privately captured payload differs"):
            self.reconcile(bytes(sample))

    def test_stream_tail_changed_leaving_first_64_bytes_identical(self):
        sample = self.capsule("different-tail")
        self.assertEqual(sample[START:START + 64], sample[START + len(DATA):START + len(DATA) + 64])
        self.assertNotEqual(sample[START:START + len(DATA)], sample[START + len(DATA):-2])
        with self.assertRaisesRegex(ValueError, "wrong data"):
            self.reconcile(sample)

    def test_reference_tail_changed_leaving_first_64_bytes_identical(self):
        bad = DATA[:-1] + bytes([DATA[-1] ^ 1])
        with self.assertRaisesRegex(ValueError, "offline reference"):
            self.reconcile(self.capsule("distinct-handle"), reference=bad)

    def test_failed_api_after_first_full_generation_scrubs_both_payloads(self):
        for mode in ("short-tail", "oversize", "overreported", "extra-byte",
                     "close-failed", "absent-denied"):
            with self.subTest(mode=mode):
                sample = self.capsule(mode)
                self.assertEqual(receipt.HEAD.unpack_from(sample)[2], 0)
                self.assertEqual(sample[START:-2], bytes(len(DATA) * 2))
                with self.assertRaisesRegex(ValueError, "not a complete"):
                    self.reconcile(sample)

    def test_wrong_operator_nonce(self):
        with self.assertRaisesRegex(ValueError, "scope or nonce"):
            self.reconcile(self.capsule("reuse"), nonce="1020304050607081")

    def test_truncated_observation_refused(self):
        with self.assertRaisesRegex(ValueError, "wrong O21 observation length"):
            self.reconcile(self.capsule("reuse")[:-1])

    def test_reserved_metadata_refused(self):
        b = bytearray(self.capsule("reuse"))
        struct.pack_into("<I", b, 12, 1)
        with self.assertRaisesRegex(ValueError, "not a complete"):
            self.reconcile(bytes(b))

    def test_genuine_reference_metadata_is_pinned_distinct_from_host(self):
        import json
        actual = json.loads(receipt.pinned(BASE, "source"))["rom"]
        self.assertEqual(actual["bytes"], len(DATA))
        self.assertNotEqual(actual["sha256"], PLAN["rom"]["sha256"])

    def test_exact_packet_excludes_only_bound_padding(self):
        pad = b"\xee"
        packet = DATA + pad
        plan = {"rom": dict(PLAN["rom"], transport_bytes=6664, packet_padding_excluded=1)}
        oracle = {"logical_file_bytes": 6663, "transport_packet_bytes": 6664,
                  "packet_padding_excluded": 1, "full_file_sha256": receipt.sha(DATA),
                  "inputs_sha256": {"transport_packet_415": receipt.sha(packet)}}
        self.assertEqual(receipt.reference_from_packet(packet, oracle, plan), DATA)
        for bad in (DATA, DATA + b"\xff", DATA[:-1] + b"\x00" + pad):
            with self.assertRaisesRegex(ValueError, "frozen packet oracle"):
                receipt.reference_from_packet(bad, oracle, plan)

    def test_host_elf_not_misidentified_as_candidate(self):
        import json
        pe = receipt.frozen_component(BASE, "pe")
        exports = json.loads(receipt.pinned(BASE, "exports"))["exports"]
        guarded = pe.classify(self.probes[-1].read_bytes(), exports)
        self.assertFalse(guarded["passes_static_probe_contract"])
        self.assertFalse(guarded["proves_boot_or_w32a"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
