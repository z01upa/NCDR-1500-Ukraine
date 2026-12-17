from unittest import TestCase
from exact_joins import verify_refs
class Verify(TestCase):
    def setUp(self):
        self.g={'secondary':[(3,4)]}
        self.xy={(3,4):{(2,4)}}
        self.owner={(1,7):10,(2,4):20}
        self.edge={'ends':[(False,7),(True,0)]}
    def test_exact(self):
        self.assertTrue(self.verify())
    def test_ambiguous(self):
        self.xy[(3,4)].add((3,4))
        with self.assertRaisesRegex(ValueError,'ambiguous'):self.verify()
    def test_unresolved(self):
        self.xy[(3,4)]={(1,7)}
        with self.assertRaisesRegex(ValueError,'unresolved'):self.verify()
    def test_wrong_head(self):
        self.xy[(3,4)]={(2,7)}
        with self.assertRaisesRegex(ValueError,'endpoint mismatch'):self.verify()
    def test_swapped_orientation(self):
        self.edge['ends'].reverse()
        with self.assertRaisesRegex(ValueError,'endpoint mismatch'):self.verify()
    def verify(self):
        return verify_refs(self.g,self.xy,self.owner,(10,20),((1,7),(2,4)),1,self.edge)
