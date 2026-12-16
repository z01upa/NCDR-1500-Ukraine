import unittest
from collections import Counter
from types import SimpleNamespace
from city_projection import projection

def parse(data, start, end):
    city, name, tail = data
    return SimpleNamespace(city_key=city, city=str(city), x=1, y=2, name=name,
        phone=b'', number_candidate=3, address=b'', tail_a=tail, tail_b=2, tail_c=3),end

class Projection(unittest.TestCase):
    def test_bags(self):
        a,b,c,d = [bytes(x) for x in ((1,2,3),(1,4,3),(2,2,3),(2,4,3))]
        kept = Counter([a,b])
        self.assertEqual(projection(Counter([a,b,c,d]),kept,parse)['equal_bags'],1)
        self.assertEqual(projection(Counter([a,b,c,c,d]),kept,parse)['unmatched_with_multiplicity_per_city'],1)
        self.assertEqual(projection(Counter([a,b,c,bytes((2,4,4))]),kept,parse)['no_retained_equivalent'],1)
        with self.assertRaises(ValueError):
            projection(Counter([a,b,c,d]),Counter([a]),parse)
