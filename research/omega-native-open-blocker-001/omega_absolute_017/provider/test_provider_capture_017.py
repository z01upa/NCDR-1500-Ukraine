"""Authored frame unit tests only; buffers and observers are not hardware captures."""

from copy import deepcopy
from struct import pack_into
import unittest

import provider_capture_017 as cap
from provider_sources_017 import MAP_PROBE, ROM_PROBE, ROM_REOPEN, ROM_LEN, sample, sha, windows


def fake_data(n, salt):
    return bytes((i * 13 + (i >> 5) + salt) & 255 for i in range(n))


def fixture(optical=True, measured_ids=False):
    """Synthetic normalizer fixture. It cannot establish a stock provider."""
    refs = {"rom": {}, "media": {"resources": {}, "iso_sha256": sha(b"not an ISO")}}
    payload = bytearray()
    rows = []
    objects = []
    count = 0
    x = cap.UNSET

    def add(op, role, gen, h=0, off=0, req=0, val=0, err=0, loc=x):
        nonlocal count
        count += 1
        rows.append((op, role, gen, h, off, req, val, err, loc, 0))

    def obj(raw, role, gen, plan):
        # Deliberately reuse a numeric user handle across closed reader objects.
        h = 73
        add(cap.OPEN, role, gen, h, val=1)
        start = count
        add(cap.SIZE, role, gen, h, val=len(raw))
        for off, req in plan:
            b = raw[off:off + req]
            add(cap.SEEK, role, gen, h, off=off, val=off)
            add(cap.READ, role, gen, h, off, req, len(b), loc=len(payload))
            payload.extend(b)
        add(cap.CLOSE, role, gen, h, val=1)
        bound = objects[-1]["raw_end"] if objects else 0
        objects.append({"generation": gen, "role": cap.ROLES[role-1], "caller_handle": h,
                        "opened_record": start, "closed_record": count,
                        "provider": "rom_object_claim" if role == 1 else "cdfs_object_claim",
                        "object_token": "authored" + str(gen), "mount": None,
                        "raw_start": bound, "raw_end": bound + 5})
        return {"bytes": len(raw), "sha256": sha(raw), "probe_windows":
                sample(lambda off, n: raw[off:off + n], len(raw), plan)}

    add(cap.ATTR, 1, 0, val=0x47)
    rom = fake_data(ROM_LEN, 7)
    refs["rom"] = obj(rom, 1, 1, ROM_PROBE)
    refs["rom"]["addressed_image_sha256"] = sha(b"not an image")
    obj(rom, 1, 2, ROM_REOPEN)
    add(cap.MISSING, 1, 0, x, err=2)
    mount = None
    if optical:
        mount = {"token": "authored", "generation": 33, "media_sha256": refs["media"]["iso_sha256"]}
        for k, role in enumerate(MAP_PROBE, 2):
            raw = fake_data(12000 + k, k * 33)
            add(cap.ATTR, k, 0, val=1)
            refs["media"]["resources"][role] = obj(raw, k, k + 1, windows(len(raw)))
            objects[-1]["mount"] = deepcopy(mount)
    f = bytearray(cap.BYTE_FRAME)
    cap.FIELDS.pack_into(f, 0, cap.MAGIC, 1, len(f), 1, int(optical), 0, 1, 2,
                         3 if measured_ids else 0, 4 if measured_ids else 0, len(rows), len(payload))
    for i, e in enumerate(rows):
        cap.EVENT.pack_into(f, cap.FIELDS.size + i * cap.EVENT.size, *e)
    f[cap.DATA:cap.DATA + len(payload)] = payload
    b = bytes(f)
    log = b"authored test only -- not a monitor log" * 2
    observer = {"schema": "omega017.provider-observer-envelope.v1", "boot": "fictional_boot",
                "nonce": "0000000100000002", "application_sha256": sha(b"no actual appl"),
                "frame_sha256": sha(b), "trace_sha256": sha(log),
                "source_image_sha256": refs["rom"]["addressed_image_sha256"],
                "caller": {"pid": 3, "tid": 4}, "opens": objects, "mounted": mount}
    return b, refs, observer, log


def change(raw, offset, value):
    b = bytearray(raw)
    pack_into("<I", b, offset, value)
    return bytes(b)


def event_field(raw, index, field, value):
    return change(raw, cap.FIELDS.size + index * cap.EVENT.size + 4 * field, value)


class ProviderFrame(unittest.TestCase):

    def setUp(self):
        self.raw, self.ref, self.observer, self.log = fixture()
        self.rom, _, _, _ = fixture(optical=False)

    def review(self, raw=None, observer=None, log=None):
        return cap.review(self.raw if raw is None else raw, self.ref, observer, log)

    def check_closed(self, report):
        for key in ("native_fields_attested", "native_windows_ce", "native_w32a",
                    "native_w32h", "native_cdfs", "native_data_manager", "authorized_for_driving"):
            self.assertIs(report[key], False)
        self.assertEqual(report["new_gates_promoted"], [])

    def test_complete_authored_values_no_acceptance(self):
        r = self.review()
        self.check_closed(r)
        self.assertEqual(r["application"]["matched_full_rom_objects"], 2)
        self.assertEqual(list(r["application"]["compared_resource_windows"]), ["ROM", *MAP_PROBE])
        self.assertEqual(r["observer"]["correlation"], "no_observer")

    def test_framing_only_not_proof_even_with_observer_claims(self):
        r = self.review(observer=self.observer, log=self.log)
        self.check_closed(r)
        self.assertEqual(r["observer"]["provider_raw_range_count"], 7)
        self.assertIs(r["requires_independent_review"], True)
        self.assertFalse(r["application"]["complete_map_file_sha_observed_in_client"])

    def test_scope_rom_only(self):
        r = self.review(self.rom)
        self.check_closed(r)
        self.assertEqual(list(r["application"]["compared_resource_windows"]), ["ROM"])

    def test_same_handle_separate_closed_generations_allowed(self):
        r = self.review()
        self.assertEqual(r["application"]["matched_rom_separate_open_generations"], [1, 2])
        self.assertEqual({e.handle for e in cap.decode(self.raw).rows if e.op == cap.OPEN}, {73})

    def test_padding_or_unknown_frame_version_rejected(self):
        for f in (self.raw[:-1], change(self.raw, 4, 2), change(self.raw, len(self.raw) - 4, 1)):
            with self.assertRaises(ValueError):
                self.review(f)

    def test_reserved_byte_rejected(self):
        with self.assertRaisesRegex(ValueError, "role or operation"):
            self.review(event_field(self.raw, 2, 9, 1))

    def test_middle_rom_change_after_prefix_rejected(self):
        changed = bytearray(self.raw)
        changed[cap.DATA + 4097] ^= 1
        with self.assertRaisesRegex(ValueError, "independent source window"):
            self.review(bytes(changed))

    def test_reopen_stale_different_middle_rejected(self):
        changed = bytearray(self.raw)
        changed[cap.DATA + ROM_LEN + 11 + 4097] ^= 1
        with self.assertRaisesRegex(ValueError, "independent source window"):
            self.review(bytes(changed))

    def test_mislabeled_read_generation_rejected(self):
        with self.assertRaisesRegex(ValueError, "generation or operation"):
            self.review(event_field(self.raw, 4, 2, 2))

    def test_cross_handle_rejected_in_same_generation(self):
        with self.assertRaisesRegex(ValueError, "foreign actual client handle"):
            self.review(event_field(self.raw, 4, 3, 74))

    def test_wrong_seek_rejected(self):
        with self.assertRaisesRegex(ValueError, "seek"):
            self.review(event_field(self.raw, 5, 6, 63))

    def test_short_payload_rejected(self):
        with self.assertRaisesRegex(ValueError, "borrowed read"):
            self.review(event_field(self.raw, 6, 6, 6598))

    def test_offset_of_payload_cannot_borrow_previous_generation(self):
        read = next(i for i, e in enumerate(cap.decode(self.raw).rows) if e.gen == 2 and e.op == cap.READ)
        with self.assertRaisesRegex(ValueError, "borrowed read"):
            self.review(event_field(self.raw, read, 8, 0))

    def test_close_status_required(self):
        close = next(i for i, e in enumerate(cap.decode(self.raw).rows) if e.op == cap.CLOSE)
        with self.assertRaisesRegex(ValueError, "close"):
            self.review(event_field(self.raw, close, 6, 0))

    def test_missing_path_rejects_permission_failure(self):
        missing = next(i for i, e in enumerate(cap.decode(self.raw).rows) if e.op == cap.MISSING)
        with self.assertRaisesRegex(ValueError, "missing-path control"):
            self.review(event_field(self.raw, missing, 7, 5))

    def test_failure_retains_boundary_without_claiming_checks_succeeded(self):
        r = self.review(change(self.raw, 20, 5))
        self.check_closed(r)
        self.assertEqual(r["application"]["first_failed_record"], 5)
        self.assertNotIn("matched_full_rom_objects", r["application"])

    def test_mismatched_nonce_or_log_rejected(self):
        bad = deepcopy(self.observer)
        bad["nonce"] = "0" * 16
        with self.assertRaisesRegex(ValueError, "digest/nonce"):
            self.review(observer=bad, log=self.log)
        with self.assertRaisesRegex(ValueError, "digest/nonce"):
            self.review(observer=self.observer, log=b"other trace")

    def test_mismatched_measured_caller_rejected(self):
        raw, ref, observer, log = fixture(measured_ids=True)
        observer["caller"]["tid"] = 5
        with self.assertRaisesRegex(ValueError, "reported application API"):
            cap.review(raw, ref, observer, log)

    def test_out_of_order_observer_byte_ranges_rejected(self):
        bad = deepcopy(self.observer)
        bad["opens"][1]["raw_start"] = 3
        with self.assertRaisesRegex(ValueError, "chronological"):
            self.review(observer=bad, log=self.log)

    def test_rom_provider_cannot_be_optical(self):
        bad = deepcopy(self.observer)
        bad["opens"][0]["mount"] = bad["mounted"]
        with self.assertRaisesRegex(ValueError, "borrow the optical"):
            self.review(observer=bad, log=self.log)

    def test_cdfs_media_generation_cannot_change(self):
        bad = deepcopy(self.observer)
        bad["opens"][3]["mount"]["generation"] -= 1
        with self.assertRaisesRegex(ValueError, "foreign media epoch"):
            self.review(observer=bad, log=self.log)

    def test_duplicate_observer_fields_rejected(self):
        with self.assertRaisesRegex(ValueError, "repeated"):
            cap.strict_json(b'{"boot":"one","boot":"two"}')


if __name__ == "__main__":
    unittest.main()
