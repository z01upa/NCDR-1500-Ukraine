# SPDX-License-Identifier: MIT
import unittest
import sh4_c_abi_014 as abi


class CAbiEvidenceTest(unittest.TestCase):
    def fixture(self):
        return [(*values, abi.TOPS[values[1]]-4, abi.TOPS[values[1]]-48)
                for values in abi.expected(25)]

    def test_independent_schedule_and_sums(self):
        rows = abi.expected(25)
        self.assertEqual(len(rows), 8)
        self.assertEqual([r[1] for r in rows], [0, 1, 2, 0, 1, 1, 2, 0])
        self.assertEqual([r[2] for r in rows], [19, 25, 37, 162, 207, 224, 258, 500])

    def test_negative_confined_to_actor_a_values(self):
        old, new = abi.expected(25), abi.expected(24)
        self.assertEqual([(a[:2], a[2]-b[2]) for a, b in zip(old, new, strict=True) if a != b],
                         [((2, 1), 1), ((5, 1), 1), ((6, 1), 1)])
        with self.assertRaisesRegex(ValueError, "outside"):
            abi.expected(26)

    def test_positive_owner_witness(self):
        self.assertEqual(abi.validate_rows(self.fixture()), abi.expected(25))

    def test_cross_owner_pointer_refused(self):
        rows = self.fixture()
        rows[2] = (*rows[2][:3], abi.TOPS[1]-4, abi.TOPS[2]-48)
        with self.assertRaisesRegex(ValueError, "private stack"):
            abi.validate_rows(rows)

    def test_moving_saved_local_refused(self):
        rows = self.fixture()
        row = rows[3]
        rows[3] = (*row[:3], row[3]-4, row[4])
        with self.assertRaisesRegex(ValueError, "moved"):
            abi.validate_rows(rows)

    def test_unaligned_stack_or_truncated_report_refused(self):
        rows = self.fixture()
        rows[0] = (*rows[0][:4], rows[0][4]-1)
        with self.assertRaisesRegex(ValueError, "private stack"):
            abi.validate_rows(rows)
        with self.assertRaisesRegex(ValueError, "observation count"):
            abi.validate_rows(rows[:-1])


if __name__ == "__main__":
    unittest.main()
