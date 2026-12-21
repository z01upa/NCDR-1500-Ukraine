"""Small closed tests for the bounded relation dependency walker."""
import unittest
from source_residual_027 import walk
class Walk(unittest.TestCase):
    def test_nested_duplicate(self):
        refs={b"r1":[b"w1",b"r2",b"w1"],b"r2":[b"w1",b"w2"]}
        self.assertEqual(walk(b"r1",refs),({b"r1",b"r2",b"w1",b"w2"},set(),False))
    def test_cycle_is_not_closed(self):
        self.assertEqual(walk(b"r1",{b"r1":[b"r2"],b"r2":[b"r1"]}),({b"r1",b"r2"},set(),True))
    def test_missing_is_not_complete(self):
        self.assertEqual(walk(b"r1",{b"r1":[b"r2"]}),({b"r1",b"r2"},{b"r2"},False))
    def test_empty_is_not_rewritten(self):
        self.assertEqual(walk(b"r1",{b"r1":[]}),({b"r1"},set(),False))
if __name__=="__main__":
    unittest.main(verbosity=2)
