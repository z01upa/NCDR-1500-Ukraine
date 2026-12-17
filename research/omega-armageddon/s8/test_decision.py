from struct import pack, pack_into, unpack_from
from unittest import TestCase, mock
from decision import distinguish
from tools.ncdr231_link.NATIVE_INTERPARCEL_LINKER import parcel_bytes


def fixture(rows):
    graph=parcel_bytes([(0,0),(1,0),(2,0),(3,0)],[],[((False,0),(False,1)),((False,2),(False,3))])
    raw=bytearray(graph)
    payload=b"".join(pack("<HBII",edge,0,rd,word) for edge,rd,word in rows)
    start=unpack_from("<H",raw,32)[0]
    raw[start:start]=payload
    for i in (9,10):
        off=unpack_from("<H",raw,i*4)[0]
        pack_into("<H",raw,i*4,off+len(payload))
    pack_into("<H",raw,34,len(rows))
    return raw


class TestDecision(TestCase):
    def test_equal_metadata_distinct_directed_edges(self):
        self.assertEqual(distinguish(fixture([(0,0,65536),(1,0,65536)]),1,1),[(0,65536,0,1)])

    def test_same_edge_other_street_or_word_not_controls(self):
        for rows,n in (([(0,0,65536),(0,0,65536)],1),
                       ([(0,0,65536),(1,1,65536)],2),
                       ([(0,0,65536),(1,0,65537)],1)):
            with self.subTest(rows=rows): self.assertEqual(distinguish(fixture(rows),n,n),[])

    def test_reverse_same_geometry_not_control(self):
        raw=fixture([(0,0,65536),(1,0,65536)])
        with mock.patch("decision.physical_read",return_value={
            "coordinates":[(0,0),(1,0)],
            "edges":[{"ends":[(False,0),(False,1)]},{"ends":[(False,1),(False,0)]}],
        }):
            self.assertEqual(distinguish(raw,1,1),[])
