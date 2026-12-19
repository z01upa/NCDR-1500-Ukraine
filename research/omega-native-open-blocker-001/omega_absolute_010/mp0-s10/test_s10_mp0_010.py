"""Synthetic structural and liability tests; real H26 readback is separate."""
from pathlib import Path
from struct import pack, unpack_from
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from s10_common_010 import (
    READER, bound_shape, decimal_grid, inspect, load_module,
)
from s10_mp0_010 import primary, publish, reshape, section_directory, select
from s10_readback_010 import load_page
from s10_reissue_turns_010 import transition

REPO = Path(__file__).resolve().parents[4]
BASE = REPO/"research/omega-native-open-blocker-001"


def test_inputs():
    # Geometry (A,M,C) with M strictly inside the box and a fourth unrelated
    # bounding-box-supporting point. Old edge 1 is oriented opposite to OSM.
    pos = [(10,10),(11,14),(16,15),(18,10)]
    opaque = b"\0\0\xff\xff"
    descriptors = [(0,opaque,((False,0),(False,1)),15),
                   (0,opaque,((False,2),(False,1)),15),
                   (0,opaque,((False,0),(False,3)),15)]
    heads = {0:{2:0,0:0},1:{0:1,1:1},2:{1:0},3:{2:1}}
    page = SimpleNamespace(position=pos,edge=descriptors,heads=heads,street={2:8},bounds=(10,10,18,15))
    a=[100,0,20,30,True,[0,0],[0,1],[[0,0,[False,0],[False,1]]]]
    b=[100,1,30,25,False,[0,2],[0,1],[[0,1,[False,2],[False,1]]]]
    c=[101,0,20,60,True,[0,0],[0,3],[[0,2,[False,0],[False,3]]]]
    source = SimpleNamespace(parcels=[page], records=[a,b,c], coords=dict(zip((20,30,25,60),pos,strict=True)),
        uses={20:2,30:1,25:1,60:1}, relation_ways=set(), relation_nodes=set(), tagged=set(),
        ways={100:(5,(20,30,25),True),101:(8,(20,60),True)}, model=lambda a,b,cos:15, cosine=())
    return source


class S10FactoryTests(unittest.TestCase):
    def test_decimal_ties_and_signed(self):
        self.assertEqual([decimal_grid(x) for x in ("0.000005","0.000015","-0.000005","-0.000015")],
                         [0,2,0,-2])
        with self.assertRaisesRegex(ValueError,"fixed point"):
            decimal_grid("4e-6")

    def test_only_actual_degree_two_internal_pair(self):
        src=test_inputs()
        by_parcel,counts=select(src)
        self.assertEqual(counts,{"qualified":1,"emitted":1})
        self.assertEqual(by_parcel[0],[(0,1,1,((10,10),(11,14),(16,15)),(15,15))])

    def test_excluded_when_same_node_in_another_way(self):
        src=test_inputs()
        src.uses[30]=2
        with self.assertRaisesRegex(ValueError,"no qualified"):
            select(src)

    def test_excluded_relation_and_all_tagged_node(self):
        for mode in ("relation_nodes","relation_ways","tagged"):
            with self.subTest(mode=mode):
                src=test_inputs()
                getattr(src,mode).add(100 if mode=="relation_ways" else 30)
                with self.assertRaisesRegex(ValueError,"no qualified"):
                    select(src)

    def test_excluded_when_metric_not_same(self):
        src=test_inputs()
        src.model=lambda a,b,c:14
        a,b,_=src.records
        _,reason=bound_shape(src,a,b,{30:1},set())
        self.assertEqual(reason,"stroke_chords_do_not_equal_existing_words_held")

    def test_excluded_when_positional_or_transport_qualifiers_unknown(self):
        src=test_inputs()
        src.ways[100]=(5,(20,30,25),False)
        with self.assertRaisesRegex(ValueError,"no qualified"):
            select(src)

    def test_excluded_named_and_bbox_extrema(self):
        src=test_inputs()
        src.parcels[0].street[1]=43
        with self.assertRaisesRegex(ValueError,"no qualified"):
            select(src)
        src=test_inputs()
        src.parcels[0].bounds=(11,10,18,15)
        with self.assertRaisesRegex(ValueError,"no qualified"):
            select(src)

    def test_actual_reshuffled_wire_and_reverse_atom(self):
        src=test_inputs()
        p=src.parcels[0]
        src.shape=load_module("_s10_test_codec",BASE/"omega_absolute_005/s10_shape_factory.py")
        reader=load_module("_s10_test_reader",inspect(
            REPO/"research/omega-armageddon/factory/tools/NCDR224_INDEPENDENT_VERIFIER.py", READER))
        original=section_directory([b""]*11,[0]*11)
        shaped,keys=reshape(src,p,original,select(src)[0][0])
        # S4 slot order on node A remains former key 2 then former key 0;
        # S7 reference 2 must be rebound to 1, never added to any curve.
        self.assertEqual(keys,{0:(0,0,True,15),1:(0,1,True,15),2:(1,0,None,15)})
        page=load_page(reader,shaped,p.bounds)
        self.assertEqual(page.arms[0],[(1,0),(0,0)])
        self.assertEqual(page.street,{1:8})
        self.assertEqual(page.paths,{0:((10,10),(11,14),(16,15))})
        self.assertEqual(page.edges[0]["length_word"],30)
        bad=bytearray(shaped)
        s5off=unpack_from("<H",bad,20)[0]
        bad[s5off+1]^=0x80
        bad[s5off+14+1]^=0x80
        with self.assertRaisesRegex(ValueError,"shaped S5 prefix"):
            load_page(reader,bad,p.bounds)

    def test_primary_signed_split_and_order(self):
        reader=load_module("_s10_s0_test_reader",inspect(
            REPO/"research/omega-armageddon/factory/tools/NCDR224_INDEPENDENT_VERIFIER.py", READER))
        coords=[(1,-32768),(1,2),(70001,2),(70001,1)]
        raw=primary(coords)
        self.assertEqual(reader.s0(raw,len(coords))[0],coords)
        with self.assertRaisesRegex(ValueError,"S0 order"):
            primary([(2,2),(1,2)])

    def test_turn_reissue_resolves_only_true_local_s4_identity(self):
        candidate = SimpleNamespace(
            arms={8:[(1,1),(0,1)],9:[(0,0)],10:[(1,0)]},
            edges=[{"ends":((False,9),(False,8)),"opaque":b"\0\0\xa1\xb2","flags":0},
                   {"ends":((False,10),(False,8)),"opaque":b"\0\0\xc3\xd4","flags":0x100}])
        other = SimpleNamespace(arms={9:[(0,0)]},edges=[
            {"ends":((False,9),(True,2)),"opaque":b"\0"*4,"flags":0x2000}])
        self.assertEqual(transition({7:candidate,8:other},[[7,0,1],[8,0,1]],[[7,1,-1]]),
                         [[7,8],[0,1,1,178,False],[1,1,0,212,True]])
        with self.assertRaisesRegex(ValueError,"missing/ambiguous"):
            transition({7:candidate},[[7,0,1]],[[7,1,1]])

    def test_turn_reissue_fails_if_duplicate_local_copies_are_passed(self):
        candidate = SimpleNamespace(arms={0:[(0,0)]},edges=[
            {"ends":((False,0),(True,1)),"opaque":b"\0"*4,"flags":0}])
        with self.assertRaisesRegex(ValueError,"missing/ambiguous"):
            transition({7:candidate},[[7,0,-1],[7,0,-1]],[[7,0,1]])

    def test_never_replace_a_tree_or_emit_unmarked(self):
        with TemporaryDirectory() as tmp:
            parent=Path(tmp)
            with self.assertRaisesRegex(ValueError,"new detached"):
                publish(parent/"wrong",{"f":b""})
            out=parent/"new.NON_DRIVABLE"
            publish(out,{"f":b"old"})
            with self.assertRaisesRegex(ValueError,"new detached"):
                publish(out,{"f":b"new"})
            self.assertEqual((out/"f").read_bytes(),b"old")


if __name__ == "__main__":
    unittest.main()
