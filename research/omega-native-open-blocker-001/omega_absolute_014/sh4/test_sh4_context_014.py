# SPDX-License-Identifier: MIT
"""Independent host-side acceptance checks; the CLI executes the real fixture."""
import struct
import unittest

import sh4_context_014 as lab


class IntegerContextOracleTest(unittest.TestCase):
    def setUp(self):
        labels = [f"mark_{actor}{n}" for n, (actor, _, _) in enumerate(lab.EVENTS, 1)]
        labels.extend(lab.FINAL_RETURNS.values())
        self.syms = {label: 0xa0000000 + ix * 4 for ix, label in enumerate(labels, 1)}
        self.good = lab.expected(self.syms, 25)

    def test_full_word_contract(self):
        self.assertEqual(len(self.good), 189)
        event_keys = tuple(k for k in self.good if k.startswith("event/"))
        self.assertEqual(event_keys, lab.event_fields())
        self.assertEqual(len(event_keys), 156)

    def test_expected_owner_and_nine_handoffs(self):
        self.assertEqual("mamabaabmbbmm", "".join(e[0] for e in lab.EVENTS))
        self.assertEqual(sum(a[0] != b[0] for a, b in zip(lab.EVENTS, lab.EVENTS[1:])), 9)

    def test_nesting_and_handoff_keep_local_words(self):
        self.assertEqual([self.good[f"event/{n:02}/local-word"] for n in (2, 4, 6, 7)],
                         [41, 41, 41, 103])
        self.assertEqual([self.good[f"event/{n:02}/sp"] for n in (5, 8, 10, 11)],
                         [0xac013ff8, 0xac013ff8, 0xac013ff8, 0xac014000])
        self.assertEqual(self.good["event/01/r8"], 0xffffffd8)
        self.assertEqual(self.good["event/13/sp"], 0xac010000)

    def test_ordinary_return_delay_slots_and_resume_sites(self):
        self.assertEqual((self.good["event/07/return-slot"], self.good["event/11/return-slot"]),
                         (77, 91))
        self.assertEqual(self.good["saved/a/pr"], self.syms["resume_a7"])
        self.assertEqual(self.good["saved/b/pr"], self.syms["resume_b11"])
        self.assertEqual(self.good["event/01/pr"], self.syms["mark_m1"])

    def test_frames_disjoint_and_guards_distinct(self):
        for task, address in (("m", 0xac00ffdc), ("a", 0xac011fe0), ("b", 0xac013fe0)):
            self.assertEqual(self.good[f"saved/{task}/sp"], address)
            self.assertEqual(self.good[f"guard/{task}/bottom"] - self.good[f"guard/{task}/top"], 32)
        self.assertEqual(len({self.good[f"guard/{x}/top"] for x in lab.TOPS}), 3)

    def test_negative_only_actor_a_r11_changes(self):
        changed = lab.expected(self.syms, 24)
        self.assertEqual(lab.delta(self.good, changed),
                         {"event/02/r11", "event/04/r11", "event/06/r11", "event/07/r11", "saved/a/r11"})
        self.assertEqual(len(lab.NEGATIVE_DELTA), 5)
        for key in lab.NEGATIVE_DELTA:
            self.assertEqual(self.good[key] ^ changed[key], 1)

    def test_extra_or_missing_effect_does_not_satisfy_negative(self):
        changed = lab.expected(self.syms, 24)
        changed["event/05/r11"] ^= 1
        self.assertNotEqual(lab.delta(self.good, changed), lab.NEGATIVE_DELTA)
        changed["event/05/r11"] ^= 1
        changed["event/02/r11"] ^= 1
        self.assertNotEqual(lab.delta(self.good, changed), lab.NEGATIVE_DELTA)
        with self.assertRaisesRegex(ValueError, "outside"):
            lab.expected(self.syms, 23)

    def test_transport_decoder_rejects_truncation_and_field_mismatch(self):
        raw = struct.pack("<II", 0xffffffff, 1)
        self.assertEqual(lab.decode_words(raw, ("a", "b")), {"a": 0xffffffff, "b": 1})
        with self.assertRaisesRegex(ValueError, "extent"):
            lab.decode_words(raw[:-1], ("a", "b"))
        with self.assertRaisesRegex(ValueError, "different fields"):
            lab.delta(self.good, {})


if __name__ == "__main__":
    unittest.main()
