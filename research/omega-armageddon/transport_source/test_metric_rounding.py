from unittest import TestCase
from metric_rounding import admissible_rounding, band


class MetricRounding(TestCase):
    def test_underidentified_small_and_cez_exception(self):
        self.assertEqual(len(admissible_rounding(700,1,2)),9)
        self.assertFalse(admissible_rounding(148199,4,512))
        self.assertEqual({m for _,m in admissible_rounding(100,1,0)},{0})
        self.assertEqual({m for _,m in admissible_rounding(100,1,1)},{0,1})

    def test_bins_exact_and_invalid(self):
        self.assertEqual([band(x) for x in (999,1000,10000,100000,10000000,10000001)],
                         ['<1m','1-10m','10-100m','100m-10km','100m-10km',None])
        for v in ((True,1,2),(1,0,2),(1,1,2**32),(-1,1,0)):
            with self.assertRaises(ValueError):
                admissible_rounding(*v)
