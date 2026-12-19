"""Validation unit tests for held output namespace, status, selector fields."""
import json
from pathlib import Path
from struct import pack_into
from tempfile import TemporaryDirectory
from unittest import TestCase

from mf005_held_readback import (
    ARCHIVE_SHA, BASE, FROZEN_SHA, HELD_NAME, LEGACY_SCALE_KEYS, MAGIC, MISSING, NEW_MP0,
    PINNED_SCALE_KEYS, ROLE_SET, changed, compare_fea, loaded_held, sha, strict_json,
)


def control_header():
    old = bytearray(404) + b"test cell bytes"
    pack_into(">I", old, 88, 4)
    ptrs = []
    for index, visits in enumerate((4, 3, 2, 4)):
        start = 100 + 76*index
        pack_into(">I", old, start+36, visits)
        ptrs += [start+40+4*i for i in range(visits)]
    for at, value in zip(ptrs, LEGACY_SCALE_KEYS, strict=True):
        pack_into(">I", old, at, value)
    new = bytearray(old)
    new[:13] = MAGIC; new[64:66] = b"08"
    for at, value in zip(ptrs, PINNED_SCALE_KEYS, strict=True):
        pack_into(">I", new, at, value)
    return bytes(old), bytes(new), ptrs


def staged_manifest(root):
    inner = root / "held"
    inner.mkdir()
    rows = {}
    for role in ROLE_SET:
        path = f"held/{role}.NON_DRIVABLE.lab"
        content = role.encode()
        (root / path).write_bytes(content)
        rows[role] = {
            "bound_to_experimental_mp0_sha256": NEW_MP0,
            "bytes": len(content), "file": path, "sha256": sha(content),
            "previous_sha256": sha(content),
        }
    return {"base": BASE, "contents_missing_vs_original_comparison_catalog_not_a_boot_requirement_list": MISSING,
            "drivable": False, "installable": False, "iso_created": False,
            "native_registration_observed": False, "mp0_changed_offsets": [64,65,66,67,68],
            "mp0_unchanged_body_sha256": sha(b"test"), "release": "NO_GO", "resources": rows,
            "source_archive_sha256": ARCHIVE_SHA, "source_manifest_sha256": FROZEN_SHA,
            "schema": "omega005-held-offline-transaction-v1"}


class HeldChecks(TestCase):
    @staticmethod
    def put(root, m):
        (root / HELD_NAME).write_text(json.dumps(m), encoding="utf-8")

    def test_uncorrupted_detached_manifest_namespace(self):
        with TemporaryDirectory() as d:
            p = Path(d)
            m = staged_manifest(p); self.put(p, m)
            got, _, files, identities = loaded_held(p)
            self.assertEqual(got, m)
            self.assertEqual(set(files), ROLE_SET)
            self.assertEqual(len(set(identities)), len(identities))

    def test_type_mix_or_old_graph_binding_rejected(self):
        with TemporaryDirectory() as d:
            p = Path(d)
            m = staged_manifest(p)
            m["resources"]["RD"]["bound_to_experimental_mp0_sha256"] = "a"*64
            self.put(p, m)
            with self.assertRaisesRegex(ValueError, "typed resource binding"):
                loaded_held(p)

    def test_unclaimed_same_bytes_slot_cannot_carry_another_path(self):
        with TemporaryDirectory() as d:
            p = Path(d)
            m = staged_manifest(p)
            m["resources"]["RD"]["file"] = "held/RT.NON_DRIVABLE.lab"
            self.put(p, m)
            with self.assertRaisesRegex(ValueError, "typed resource binding"):
                loaded_held(p)

    def test_status_zero_or_unknown_status_not_accepted_as_false(self):
        with TemporaryDirectory() as d:
            p = Path(d)
            m = staged_manifest(p)
            m["native_registration_observed"] = 0
            self.put(p, m)
            with self.assertRaisesRegex(ValueError, "unsupported release"):
                loaded_held(p)
            m.update(native_registration_observed=False, device_claim="tested")
            self.put(p, m)
            with self.assertRaisesRegex(ValueError, "unreviewed field"):
                loaded_held(p)

    def test_extra_resource_or_wrong_suffix_rejected(self):
        with TemporaryDirectory() as d:
            p = Path(d)
            m = staged_manifest(p); self.put(p,m)
            (p / "held/extra.lab").write_bytes(b"test")
            with self.assertRaisesRegex(ValueError, "unexpected file"):
                loaded_held(p)

    def test_child_symlink_rejected(self):
        with TemporaryDirectory() as d:
            p = Path(d)
            m = staged_manifest(p); self.put(p,m)
            (p / "held/RD.NON_DRIVABLE.lab").unlink()
            (p / "held/RD.NON_DRIVABLE.lab").symlink_to("RT.NON_DRIVABLE.lab")
            with self.assertRaisesRegex(ValueError, "symbolic"):
                loaded_held(p)

    def test_duplicate_json_fields_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            strict_json(b'{"release":"NO_GO","release":"GO"}')

    def test_detached_fea_shapes_and_13_scale_words(self):
        old, new, ptrs = control_header()
        proof = compare_fea(old,new)
        self.assertEqual(proof["physical_change_count_vs_mf002"],41)
        self.assertEqual(proof["scale_word_offsets"],ptrs)

    def test_fea_outside_header_cell_edit_rejected_even_at_equal_length(self):
        old, new, _ = control_header()
        with self.assertRaisesRegex(ValueError, "outside"):
            compare_fea(old, new[:-1] + b"X")

    def test_fea_unknown_subversion_rejected(self):
        old, new, _ = control_header()
        v = bytearray(new); v[66:69] = b".40"
        with self.assertRaisesRegex(ValueError, "unknown"):
            compare_fea(old, bytes(v))

    def test_different_length_never_truncates_diff(self):
        with self.assertRaisesRegex(ValueError, "length changed"):
            changed(b"ABC", b"AB")
