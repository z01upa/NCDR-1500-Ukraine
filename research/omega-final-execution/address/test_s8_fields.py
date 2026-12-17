import unittest
from collections import Counter
from s8_fields import fields, section, check


class S8Tests(unittest.TestCase):
    def test_signed10(self):
        for d in range(-512, 512):
            encoded = ((d & 255) << 8) | (((d >> 8) & 3) << 6)
            self.assertEqual(fields(encoded | 0x1003d), (1, 3, 3, 1, d))

    def test_bounds(self):
        for value in (-1, 2**32):
            with self.assertRaises(ValueError):
                fields(value)
        for raw in (bytes(45), bytes(46), bytes(32)+bytes.fromhex('2e0001003900')+bytes(18)):
            with self.assertRaises(ValueError):
                section(raw)

    def test_correlation_and_disruption(self):
        c = Counter()
        check([(4,0,9,0x1000d), (4,0,9,0x20003)], c)
        self.assertEqual(c['paired'], 1)
        self.assertEqual(c['pair_mismatch'] + c['anchor_mismatch'], 0)
        check([(4,0,9,0x1000d), (4,0,9,0x2010d)], c)
        for k in ('pair_mismatch','anchor_mismatch','single_odd_delta'):
            self.assertEqual(c[k], 1)

    def test_end_discriminator(self):
        c = Counter()
        check([(4,0,9,0x1800d)], c)
        self.assertEqual(c['signed8_nonpositive'], 1)
        self.assertEqual(c['end_outside'], 0)
