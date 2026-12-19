import unittest
from mf005_s8_source_screen import compare_projection, choose, street


class SourceScreen(unittest.TestCase):
    def test_directed_offset_reversal(self):
        a,b,p=(0.00,0.00),(0.0004,0.00),(0.0001,0.00004)
        u=compare_projection(p,a,b)
        v=compare_projection(p,b,a)
        self.assertAlmostEqual(u[1],.25)
        self.assertAlmostEqual(v[1],.75)
        self.assertAlmostEqual(u[3],-v[3])

    def test_unambiguous_interior_geometry_only(self):
        why,trip=choose((.0001,.00004),[('A',(0.,0.),(.0004,0.)),
                                         ('B',(0.,.00022),(.0004,.00022))])
        self.assertEqual(why,'single_geometry_hypothesis')
        self.assertEqual(trip[0],'A')

    def test_ambiguity_not_broken_by_label_or_order(self):
        opt=[('A',(0.,0.),(.0004,0.)),('B',(0.,0.),(.0004,0.))]
        for x in (opt,opt[::-1]):
            self.assertEqual(choose((.0001,.00004),x),('no_clear_nearest_geometry_occurrence',None))

    def test_near_endpoint_or_axis_held(self):
        x=[('A',(0.,0.),(.0004,0.))]
        self.assertEqual(choose((0.,.00004),x)[0],'projection_not_clearly_in_interior')
        self.assertEqual(choose((.0001,0.),x)[0],'projection_near_centerline')

    def test_literal_not_translated(self):
        self.assertEqual(street(' ВУЛ.    Іванова '),'іванова')
        self.assertNotEqual(street('Іванова'),street('Ivanova'))


if __name__=='__main__':
    unittest.main()
