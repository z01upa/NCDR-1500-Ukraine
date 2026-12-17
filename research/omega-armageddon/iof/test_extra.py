"""Boundary tests for the structural read-only IOF/IL checker."""
import unittest
from struct import pack, pack_into

from audit import audit
from test_audit import fixture


class Boundaries(unittest.TestCase):
    def test_exact_cap_and_missing_cap_nul(self):
        rd, typ, io, il, position = fixture()
        rd[178:214] = b'A' * 36
        typ[161:202] = b'B' * 41
        stem = b'A' * 36 + b' ' + b'B' * 8
        first = pack('<II3x', 1, 4098)
        second = pack('<II3x', 2, 4099) + b'B\x00'
        self.assertEqual(audit(rd, typ, io, il[:94] + first + stem + b'\x00' + second, position), (3, 1, 2))
        with self.assertRaises(ValueError):
            audit(rd, typ, io, il[:94] + first + stem + b'B\x00' + second, position)

    def test_resolved_key_one_unit_outside_owner(self):
        rd, typ, io, il, _ = fixture()
        for invalid in ((9, 10), (10, 9), (21, 20), (20, 21)):
            with self.subTest(position=invalid), self.assertRaisesRegex(ValueError, 'S4/owner'):
                audit(rd, typ, io, il, lambda b, i: invalid if i == 2 else (20, 20))

    def test_alias_not_inferred_even_if_labels_match(self):
        rd, typ, io, il, position = fixture()
        rd[238:239] = b'A'
        pack_into('<H', rd, 219, 1)
        second_at = 94 + 11 + len(b'A ST\x00')
        il[second_at:] = pack('<II3x', 2, 4099) + b'A ST\x00'
        self.assertEqual(audit(rd, typ, io, il, position), (3, 1, 2))
        pack_into('<I', il, second_at, 1)
        with self.assertRaisesRegex(ValueError, 'target'):
            audit(rd, typ, io, il, position)
