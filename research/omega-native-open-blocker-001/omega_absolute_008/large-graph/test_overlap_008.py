import unittest
from overlap_008 import compare


def row(s5, length=9):
    return dict(source_nodes=[11,12],xy=[[18,20],[20,29]],length_units=length,parcel=0,s5=s5)


class Overlap(unittest.TestCase):
    def test_shared_geometry_key_differs(self):
        a={(5,1):[row(6)],(6,1):[row(8)]}
        b={(5,1):[row(11)],(7,1):[row(8)]}
        result=compare(a,b)
        self.assertEqual((result["common_source_occurrences"],result["differing_physical_keys"]), (1,1))
        self.assertEqual((result["only_left"],result["only_right"]),(1,1))

    def test_false_reuse_of_source_id_is_detected(self):
        a={(5,1):[row(6)]}
        b={(5,1):[row(6,10)]}
        with self.assertRaisesRegex(ValueError,"divergent"):
            compare(a,b)


if __name__=="__main__":
    unittest.main()
