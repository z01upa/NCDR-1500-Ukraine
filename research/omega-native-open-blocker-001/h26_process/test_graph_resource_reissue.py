import struct
import unittest
from unittest.mock import patch
import zlib
import graph_resource_reissue as h

def node(refs,sides):
    return dict(refs=refs,prefix=bytes([len(refs)+sum(s<<(4+i) for i,s in enumerate(sides)),0]),suffix=b"")
def edge(a,b,fa=False,fb=False):
    return dict(ends=[(fa,a),(fb,b)],flags=0x1000*fa+0x2000*fb,opaque=b"\0\0\xff\xff",length_word=1)
def parcel(xy,secondary,nodes,edges):
    return (None,dict(coordinates=xy,secondary=secondary,nodes=nodes,edges=edges),[],0)
def fixture():
    base=[parcel([(0,0),(1,0),(2,0)],[],{0:node([0],[0]),1:node([0,1],[1,0]),2:node([1],[1])},
           [edge(0,1),edge(1,2)])]
    rows=[[11,0,1,2,True,[0,0],[0,1],[[0,0,[False,0],[False,1]]]],
          [11,1,2,3,True,[0,1],[0,2],[[0,1,[False,1],[False,2]]]]]
    revised=[parcel([(0,0),(1,0)],[(2,0)],{0:node([0],[0]),1:node([0,1],[1,0])},
              [edge(0,1),edge(1,0,fb=True)]),
             parcel([(2,0)],[(1,0)],{0:node([0],[1])},[edge(0,0,fa=True)])]
    return base,rows,revised

class Contract(unittest.TestCase):
    def test_s7_type_tag_and_sorted_positive_negative(self):
        row=lambda s5,tag,rd:struct.pack("<HBI",s5,tag,rd)
        self.assertEqual(h.read_s7(row(0,0,13)+row(1,0,3),2,2),[(0,13),(1,3)])
        for bad,n in [(row(2,0,13),1),(row(0,1,13),1),(row(0,0,2976),1),
                      (row(1,0,3)+row(0,0,13),2),(row(0,0,3)+row(0,0,13),2),(b"\x00",1)]:
            with self.assertRaises(ValueError):h.read_s7(bad,n,2)
    def test_new_reciprocal_reconstructs_both_physical_keys_without_copying(self):
        with patch.object(h,"LOGICAL",2):
            rows,old,new,heads,prior,added=h.crosswalk(*fixture())
        self.assertEqual((heads,prior,added),(3,0,1))
        self.assertEqual(old[(11,1,2,3)],[(0,1)])
        self.assertEqual(new[(11,1,2,3)],[(0,1),(1,0)])
        self.assertEqual(rows[1][6],[1,0])
    def test_dropped_copy_or_changed_orientation_or_length_rejected(self):
        with patch.object(h,"LOGICAL",2):
            for field in ("missing","orientation","length"):
                a,b,c=fixture()
                if field=="missing":
                    c[-1][1]["edges"].clear()
                elif field=="orientation":
                    c[-1][1]["nodes"][0]["prefix"]=b"\x01\x00"
                else:
                    c[-1][1]["edges"][0]["length_word"]=2
                with self.assertRaises(ValueError):h.crosswalk(a,b,c)
    def test_zip1_exact_logical_and_no_trailing_stream(self):
        plain=b"P"*94
        q=zlib.compress(plain)
        mk=lambda x:struct.pack("<4sIIIII",b"zip\x01",3072,len(plain),len(x),24,24+len(x))+x
        self.assertEqual(h.zip1(mk(q)),(plain,1))
        for x in (q[:-1],q+b"\x01"):
            with self.assertRaises(ValueError):h.zip1(mk(x))
    def test_strict_json_duplicate_does_not_override(self):
        with self.assertRaises(ValueError):
            h.strict_json(b'{"release":"YES","release":"NO_GO"}')
if __name__=="__main__":
    unittest.main()
