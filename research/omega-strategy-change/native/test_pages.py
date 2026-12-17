import unittest
from pages import review


class Pages(unittest.TestCase):
    def test_partial(self):
        self.assertEqual(review([['A','B']], 3, 'C', first_seen=True), 'UNKNOWN')
        self.assertEqual(review([['A','B']], None, 'C', first_seen=True, last_seen=True), 'UNKNOWN')
        self.assertEqual(review([], 0, 'C', first_seen=True, last_seen=True), 'UNKNOWN')

    def test_ordered(self):
        pages = [['A','B'], ['B','C']]
        self.assertEqual(review(pages, 3, 'c'), 'VISIBLE')
        self.assertEqual(review(pages, 3, 'D'), 'UNKNOWN')
        self.assertEqual(review(pages, 3, 'D', first_seen=True, last_seen=True), 'NOT_LISTED')

    def test_reject(self):
        for pages in [[['A','B'],['C','D']], [['A','B'],['B','A']], [['A'],['A']], [['A','a']]]:
            with self.assertRaises(ValueError):
                review(pages, 4, 'D')
        with self.assertRaises(ValueError):
            review([['A']], True, 'D')
