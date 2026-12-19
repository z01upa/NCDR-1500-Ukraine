"""Independently join the *offline* reference tools to the packet checker.

MF006_CAPTURE_INTEROP_INPUTS is a JSON list of the checkout, private ROM
plan folder, private p80 plan folder, and p80 receipt file. The synthetic
events below test packet classification only; no events came from CE.
"""
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from capture_check import BASE, ORIGINAL, ROM, assess
import rom_reference


def digest(data):
    return sha256(data).hexdigest()


@unittest.skipUnless("MF006_CAPTURE_INTEROP_INPUTS" in os.environ, "requires built local references")
class ReferenceInterop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        repo, cls.rom, cls.p80, p80_receipt = map(Path, json.loads(os.environ["MF006_CAPTURE_INTEROP_INPUTS"]))
        legacy = repo / "research/omega-native-open-blocker-001"
        cls.old_disc = json.loads((legacy / "genesis_001/PHYSICAL-WITNESS.json").read_bytes())
        cls.old_isolated = json.loads((legacy / "genesis_001/NATIVE-ORIGINAL-BYTES.json").read_bytes())
        cls.new_disc = json.loads(p80_receipt.read_bytes())

    def setUp(self):
        self.scratch = Path(self.enterContext(TemporaryDirectory()))

    @staticmethod
    def load_plan(plan_root):
        return json.loads((plan_root / "plan.json").read_bytes())

    def artifact(self, name, data):
        (self.scratch / name).write_bytes(data)
        return {"file": name, "sha256": digest(data)}

    def packet_fixture(self, plan_root):
        plan = self.load_plan(plan_root)
        is_rom = plan["stage"] == "rom_file"
        volume = "ROM" if is_rom else "synthetic.volume"
        handle = "synthetic.handle"
        ref = (plan_root / plan["reference"]["file"]).read_bytes()
        start = plan["reference_offset"]
        packed = self.artifact("read.bin", ref[start:start + plan["read_size"]])
        raw = None if is_rom else (plan_root / plan["decoded_reference"]["file"]).read_bytes()
        entries = {
            "service_created": dict(service="W32A", methods=63, api_set="synthetic.api"),
            "service_registered": dict(service_number=20, api_set="synthetic.api"),
            "media_lock": dict(volume=volume),
            "open": dict(path=plan["path"], volume=volume, handle=handle),
            "seek": dict(handle=handle, offset=plan["offset"], position=plan["offset"]),
            "read": dict(handle=handle, offset=plan["offset"], requested=plan["read_size"],
                         received=plan["read_size"],
                         buffer="synthetic.buffer", capture=packed),
            "close": dict(handle=handle),
        }
        if raw is not None:
            entries["inflate"] = dict(input=packed["sha256"], input_buffer="synthetic.buffer",
                                      decoded=len(raw), output=self.artifact("inflate.bin", raw))
        session = "synthetic.dataset.interop"
        events = [dict(kind=kind, ordinal=i, session=session, success=True, **entries[kind])
                  for i, (kind, _) in enumerate(ROM if is_rom else ORIGINAL, 1)]
        trace = dict(base=BASE, stage=plan["stage"], scope="synthetic", state="complete", session=session,
                     run_log=self.artifact("fixture.log", b"SYNTHETIC HOST-ONLY BINDING CHECK\n"), events=events)
        return trace, plan

    def test_rom_and_p80_never_claim_live(self):
        for root in (self.rom, self.p80):
            with self.subTest(stage=root.name):
                trace, plan = self.packet_fixture(root)
                result = assess(trace, self.scratch, plan, root)
                self.assertEqual((result["state"], result["release"]), ("synthetic_control_only", "NO_GO"))
                self.assertIsNone(result["first_missing_event"])

    def test_distinct_live_witness_gate(self):
        # Explicitly a validator test that an operator claim cannot release.
        for root in (self.rom, self.p80):
            with self.subTest(stage=root.name):
                trace, plan = self.packet_fixture(root)
                trace["scope"] = "operator_claimed_live"
                result = assess(trace, self.scratch, plan, root)
                self.assertEqual((result["state"], result["release"]), ("requires_independent_review", "NO_GO"))

    def test_pinned_rom_rejects_other_path_and_off_by_one(self):
        trace, plan = self.packet_fixture(self.rom)
        trace["scope"] = "operator_claimed_live"
        for field, v in (("path", r"\Windows\other.fnt"), ("offset", 1)):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "pinned ROM-file"):
                assess(trace, self.scratch, {**plan, field: v}, self.rom)
        self.assertEqual(plan["reference"]["sha256"], rom_reference.HEAD_SHA)

    def test_p80_continuous_session_and_buffer_identity(self):
        trace, plan = self.packet_fixture(self.p80)
        trace["scope"] = "operator_claimed_live"
        for index, field, value, reason in (
            (1, "session", "another.synthetic.session", "mixed cold sessions"),
            (2, "offset", plan["offset"] - 1, "wrong file offset"),
            (2, "position", plan["offset"] - 1, "wrong reported seek position"),
            (3, "requested", plan["read_size"] - 1, "short or mismatched"),
            (5, "success", 1, "event did not record success"),
            (4, "input_buffer", "different.buffer", "not linked"),
        ):
            altered = deepcopy(trace)
            altered["events"][index][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, reason):
                assess(altered, self.scratch, plan, self.p80)

    def test_reference_receipts_lineage_and_sectors(self):
        old, new = self.old_disc, self.new_disc
        p80 = next(x for x in old["original"]["witnesses"] if x["physical_ordinal"] == 80)
        self.assertEqual((old["original_iso_sha256"], old["source_member"]), (new["iso_sha256"], new["member"]))
        self.assertEqual((p80["stored_bytes"], p80["logical_bytes"]), (new["packed_bytes"], new["decoded_bytes"]))
        self.assertEqual(p80["file_byte_offset"], new["logical_offset"])
        self.assertEqual((p80["stored_sha256"], p80["decoded_sha256"]), (new["packed_sha256"], new["decoded_sha256"]))
        relative_lba, within = divmod(new["logical_offset"], 2048)
        first_lba = old["original_member_first_sector"] + relative_lba
        last_lba = first_lba + (within + new["packed_bytes"] - 1) // 2048
        self.assertEqual((first_lba, within, last_lba), (77809, 736, 77815))
        self.assertFalse(self.old_isolated["provider_read"])
        def matches(o):
            if isinstance(o, dict):
                yield o
                for value in o.values():
                    yield from matches(value)
            elif isinstance(o, list):
                for value in o:
                    yield from matches(value)
        shifted = [x for x in matches(self.old_isolated)
                   if x.get("wrong_offset_rejected_by_host_zlib") is True]
        self.assertEqual(len(shifted), 1)
        self.assertEqual((shifted[0]["file_offset"], shifted[0]["sha256"]),
                         (new["logical_offset"] - 1, new["shifted_sha256"]))


if __name__ == "__main__":
    unittest.main()
