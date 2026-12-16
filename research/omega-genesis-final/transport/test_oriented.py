import unittest
from oriented import assess,normalized

class Controls(unittest.TestCase):
    def test_slot_flip(self):
        self.assertEqual(normalized(0x100,True),0x200)
        self.assertEqual(normalized(0x200,True),0x100)
        self.assertEqual(normalized(0x300,True),0x300)

    def test_independent_word_and_flag_errors(self):
        pair=[(0,(11,0x100,3)),(1,(11,normalized(0x200,True),3))]
        self.assertEqual(assess(pair),('word_same','mask_same','low_same'))
        self.assertEqual(assess(pair[:1]+[(1,(12,0x100,3))]),('word_diff','mask_same','low_same'))
        self.assertEqual(assess(pair[:1]+[(1,(11,0x200,3))]),('word_same','mask_diff','low_same'))
        self.assertEqual(assess(pair[:1]+[(1,(11,0x100,4))]),('word_same','mask_same','low_diff'))
        self.assertEqual(assess(pair+pair[:1]),'ambiguous')
        self.assertEqual(assess(pair[:1]),'unpaired')
