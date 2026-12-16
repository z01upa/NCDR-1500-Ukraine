import unittest
from struct import unpack
from scale_slots import encode


class ScaleSlots(unittest.TestCase):
    def test_overwrite_then_carry(self):
        rows = [unpack(">5I", b) for b in encode([[1,2,3,4],[5],[6,7],[8]])]
        self.assertEqual(rows[-1], (1,8,7,3,4))

    def test_bounds(self):
        for levels in [[[1,2],[2]], [[0]], [[]], [[1,2,3,4,5]]]:
            with self.assertRaises(ValueError):
                list(encode(levels))
