import unittest
from iof_initial_capacity_013 import initial_slots


class InitialSlots(unittest.TestCase):
    def test_explicit_stop_after_96(self):
        self.assertEqual([initial_slots(0,i) for i in (2,95,96,97,146)],[2,95,96,96,96])

    def test_implicit_constant_headroom(self):
        self.assertEqual([initial_slots(1,i) for i in (0,2,96,918)],[64,66,160,982])

    def test_equal_scalar_not_equal_capacity(self):
        for i in (2,32,96,100):
            with self.subTest(i=i):
                self.assertNotEqual(initial_slots(0,i),initial_slots(1,i))

    def test_invalid_explicit_empty_or_short_list(self):
        for i in (0,1):
            with self.assertRaisesRegex(ValueError,"outside observed"):
                initial_slots(0,i)

    def test_unsupported_modes_and_counts(self):
        for m,i in ((2,2),(False,2),(1,True),(1,-1),(0,0x4000)):
            with self.assertRaisesRegex(ValueError,"outside observed"):
                initial_slots(m,i)


if __name__=="__main__":
    unittest.main()
