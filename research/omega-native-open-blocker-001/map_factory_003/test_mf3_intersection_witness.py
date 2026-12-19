from pathlib import Path
from struct import pack
from types import SimpleNamespace as S
from tempfile import TemporaryDirectory
from unittest import TestCase

from mf3_intersection_witness import (candidates, compare_incidence, packed_s4,
                                      parse_rd, run, summarize)
from mf3_original_il_unique import explicit_rows, observe


def rd_line(city,name,dx=200):
    return pack("<IIiiii36s",city,0,-100,-100,dx,200,name)


def rd_bundle(rows):
    return b"\x00"*86+pack("<II",len(rows),94+60*len(rows))+b"".join(rows)


def toy():
    p0=S(heads={0:{0:0}}, positions=[(0,0)],foreign=[(1,0)],
         edges=[S(ends=((False,0),(True,0)))], names={0:0})
    p1=S(heads={0:{0:1,1:0},1:{1:1}}, positions=[(1,0),(2,0)], foreign=[(0,0)],
         edges=[S(ends=((True,0),(False,0))), S(ends=((False,0),(False,1)))],
         names={0:0,1:1})
    rows=[[111,0,5,6,True,[0,0],[1,0],[[0,0,[False,0],[True,0]],[1,0,[True,0],[False,0]]]],
          [222,0,6,7,True,[1,0],[1,1],[[1,1,[False,0],[False,1]]]]]
    rd=parse_rd(rd_bundle([rd_line(0,b"A"),rd_line(0,b"B")]))
    return (p0,p1),rd,rows


class IntersectionProof(TestCase):
    def test_two_labels_on_one_road_are_not_two_arms(self):
        self.assertEqual(candidates({1:{(1,0)},2:{(1,0)}}),set())
        self.assertEqual(candidates({1:{(1,0)},2:{(1,0),(2,0)}}),{(1,2)})

    def test_distinct_same_xy_heads_cannot_create_witness(self):
        rd=parse_rd(rd_bundle([rd_line(0,b"A"),rd_line(0,b"B")]))
        inc={(0,0):{0:{(77,1)}},(0,1):{1:{(78,1)}}}
        proof=summarize(rd,inc,{},{(0,0):(0,0),(0,1):(0,0)})
        self.assertEqual(proof["counts"]["undirected_pairs"],0)
        self.assertEqual(proof["counts"]["false_pair_xy_merge_witnesses"],1)

    def test_reciprocal_seam_inclusive(self):
        parcels,rd,rows=toy()
        l,seam,xy,scopes=compare_incidence(parcels,rd,rows)
        out=summarize(rd,l,seam,xy)["counts"]
        self.assertEqual(scopes["named_physical_s7"],3)
        self.assertEqual(scopes["named_logical_occurrences"],2)
        self.assertEqual(out["unique_head_pairs"],1)
        self.assertEqual(out["needs_at_least_one_cross_parcel_arm_head_pair_witnesses"],1)

    def test_incomplete_reciprocal_copy_fails_closed(self):
        parcels,rd,rows=toy()
        rows[0][-1].pop()
        with self.assertRaisesRegex(ValueError,"reciprocal owners"):
            compare_incidence(parcels,rd,rows)

    def test_malformed_seam_coordinates_do_not_rebind(self):
        parcels,rd,rows=toy()
        parcels[1].foreign[0]=(2,0)
        with self.assertRaisesRegex(ValueError,"remote S2"):
            compare_incidence(parcels,rd,rows)

    def test_wrong_s4_value_fails_even_if_other_valid_head(self):
        parcels,rd,rows=toy()
        rows[0][-2]=[1,1]
        with self.assertRaisesRegex(ValueError,"remote S2|S4 incidence|not bijective"):
            compare_incidence(parcels,rd,rows)

    def test_reciprocal_rd_label_drift_fails_closed(self):
        parcels,rd,rows=toy()
        parcels[1].names[0]=1
        with self.assertRaisesRegex(ValueError,"copies disagree"):
            compare_incidence(parcels,rd,rows)

    def test_city_domain_not_merged_even_for_same_stem(self):
        rd=parse_rd(rd_bundle([rd_line(0,b"A"),rd_line(1,b"A")]))
        inc={(0,3):{0:{(77,1)},1:{(78,1)}}}
        out=summarize(rd,inc,{},{(0,3):(0,0)})["counts"]
        self.assertEqual(out["same_stem_distinct_city_head_pair_witnesses"],1)
        self.assertEqual(out["same_city_head_pair_witnesses"],0)

    def test_pack_s4_range_not_untyped_numeric_rebinding(self):
        self.assertEqual(packed_s4((80,24)),0x50018)
        for bad in [(0,4096),(-1,2),(1<<20,0),(True,0)]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                packed_s4(bad)

    def test_side_of_owner_rd_not_optional(self):
        rd=parse_rd(rd_bundle([rd_line(0,b"A",10),rd_line(0,b"B")]))
        with self.assertRaisesRegex(ValueError,"outside author RD"):
            summarize(rd,{(0,2):{0:{(77,1)},1:{(78,1)}}},{},{(0,2):(0,0)})

    def test_wrong_input_archive_fails_before_readback(self):
        actual=Path(__file__).resolve().parent.parent/"map_factory_002"
        if not (actual/"h26_metric_readback.py").exists():
            # The shared scratch tests use the same checkout as CLI.
            actual=Path("/tmp/mf3_base/research/omega-native-open-blocker-001/map_factory_002")
        with TemporaryDirectory() as temporary:
            arc=Path(temporary)/"fake_author.zip"
            arc.write_bytes(b"not the source of truth")
            with self.assertRaisesRegex(ValueError,"archive/mixed"):
                run(arc,actual)


class OriginalProof(TestCase):
    @staticmethod
    def io(count,first=94):
        return b"\0"*94+pack("<IHIHIH",first,count,0,0x8000,0,0x8002)

    @staticmethod
    def il(target_last=2):
        return b"\0"*94+pack("<II3s2sII3s2s",1,0,b"\0"*3,b"A\0",
                             target_last,0x2000,b"\0"*3,b"B\0")

    def test_preserves_direction_and_only_explicit_members(self):
        kinds,spans,rows=explicit_rows(self.io(2),self.il(),3)
        self.assertEqual(list(kinds),[1,0,0])
        self.assertEqual(dict(spans),{0:2})
        self.assertEqual(rows,{1:0,2:0x2000})

    def test_rejects_duplicate_explicit_target(self):
        with self.assertRaisesRegex(ValueError,"duplicate directed target"):
            explicit_rows(self.io(2),self.il(1),3)

    def test_rejects_wrong_pointer_and_unreferenced_rows(self):
        with self.assertRaisesRegex(ValueError,"explicit span"):
            explicit_rows(self.io(2,95),self.il(),3)
        with self.assertRaisesRegex(ValueError,"unreferenced"):
            explicit_rows(self.io(2),self.il()+b"A",3)

    def test_observer_not_choose_first_or_last(self):
        d={}
        observe(d,33,0x1fe0)
        self.assertEqual(d[33],0x1fe0)
        observe(d,33,0x3000)
        self.assertEqual(d[33],-1)
        observe(d,33,0x4000)
        self.assertEqual(d[33],-1)
