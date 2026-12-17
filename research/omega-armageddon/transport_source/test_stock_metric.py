from collections import Counter
from unittest import TestCase
from stock_metric import measures,score


class StockMetric(TestCase):
    def test_full_shape_outperforms_chord(self):
        c=Counter()
        self.assertTrue(score(c,120000,90000,394,800))
        self.assertEqual((c['feet'],c['curves_fit_full_feet'],c['curves_fit_chord_feet'],c['shuffled_feet']),(1,1,0,0))
        self.assertFalse(score(c,120000,90000,800,394))
        self.assertEqual(c['shuffled_feet'],1)
        self.assertIsNone(score(c,90000,80000,394,800))

    def test_loop_is_not_zero_length(self):
        def dist(a,b):
            return 0 if a==b else 90000
        self.assertEqual(measures([(0,0),(123,456),(0,0)],dist),(180000,0))
