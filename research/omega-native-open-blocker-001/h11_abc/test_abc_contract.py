from hashlib import sha256
import unittest

from abc_contract import check_detached, evidence_ledger, require_full_authoring
from edition_text import format_text, toc_fields


class ContractTests(unittest.TestCase):
    def test_self_consistent_caller_cannot_promote_guessed_terminal(self):
        order, storage = b" AB", b"A:"
        receipt = check_detached(order, 58, storage, order_pin=sha256(order).hexdigest(),
                                 storage_pin=sha256(storage).hexdigest(), reviewed_terminal=58)
        self.assertEqual(receipt["stored_not_in_repertoire"], [58])
        self.assertEqual(receipt["input_status"], "caller_pinned_lab_only")
        self.assertFalse(receipt["native_accepted"])
        self.assertFalse(receipt["full_abc_emitted"])
        self.assertIn("terminal_authority", receipt["blocked_gates"])
        with self.assertRaisesRegex(ValueError, "NO_GO"):
            require_full_authoring()

    def test_stale_pin_rejected(self):
        with self.assertRaisesRegex(ValueError, "hash differs"):
            check_detached(b" BA", 58, b"A:", order_pin=sha256(b" AB").hexdigest(),
                           storage_pin=sha256(b"A:").hexdigest(), reviewed_terminal=58)

    def test_bulk_fetch_is_not_necessity(self):
        fields = {r["span"]: r for r in evidence_ledger()}
        self.assertEqual(fields["size_86_90"]["author_rule"], "structural_extent")
        self.assertTrue(all(r["native_required"] is None for r in fields.values()))
        self.assertEqual(fields["post_NUL_through_63"]["author_rule"],"unknown")

    def test_publish_text_width_and_preserved_digits(self):
        self.assertEqual(format_text(b"TEST",b"123.00.009.02"),b"TEST12300009.02\0")
        self.assertEqual(format_text(b"T",b"123.00.009.02"),b"T12300009.02\0")

    def test_reject_ambiguous_or_overlong_input(self):
        for code, version in ((b"TESTS",b"123.00.009.02"),(b"TEST",b"123.0.0009.02"),
                              (b"TE\0ST",b"123.00.009.02"),(b"test",b"123.00.009.02")):
            with self.subTest(code=code,version=version), self.assertRaises(ValueError):
                format_text(code,version)

    def test_title_is_not_database_code(self):
        toc=b"db: t(2009Q4)\nArea: Different title\nVersion: 123.00.009.02\n"
        self.assertEqual(toc_fields(toc),(b"T",b"Different title",b"123.00.009.02"))
        with self.assertRaises(ValueError):
            toc_fields(toc+b"Version: 222.00.009.02\n")
