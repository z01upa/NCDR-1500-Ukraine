#!/usr/bin/env python3
"""Written-from-scratch, disabled wire controls for the independent classifier."""
from collections import defaultdict
from decimal import Decimal
from pathlib import Path
from struct import pack, pack_into
from tempfile import TemporaryDirectory
import subprocess
import sys
import unittest

import h26_geometry_classifier as c


def piece(local, external, rows, named=()):
    # Independent minimal record writer: no production compiler imports.
    refs = defaultdict(list)
    s5 = bytearray()
    shape_data = []
    for k,(a,b,foreign0,foreign1,shape,length) in enumerate(rows):
        f = (0x1000 if foreign0 else 0) | (0x2000 if foreign1 else 0)
        if shape is not None:
            f |= 0x8000
            shape_data.append(b"".join(pack("<hh",dx,dy) for dx,dy in shape))
        if not foreign0:
            refs[a].append((k,0))
        if not foreign1:
            refs[b].append((k,1))
        s5.extend(pack("<HIHHI",f,0,a,b,length))
    s4 = bytearray()
    for i in range(len(local)):
        seq = refs[i]
        assert 1 <= len(seq) <= 4
        side_mask = sum(side<<lane for lane,(_,side) in enumerate(seq))
        s4.extend(bytes((len(seq)|(side_mask<<4),0)))
        s4.extend(b"".join(pack("<H",edge) for edge,_ in seq))
        s4.extend(bytes(8-len(seq)*2))
    if shape_data:
        at = 2*(len(shape_data)+1)
        ix = [at]
        for b in shape_data:
            at += len(b)
            ix.append(at)
        s10 = pack("<"+"H"*len(ix),*ix)+b"".join(shape_data)
    else:
        s10 = b""
    sections = (b"".join(pack("<Hii",0,*xy) for xy in local),b"",
                b"".join(pack("<Hii",0,*xy) for xy in external),b"",bytes(s4),bytes(s5),
                b"",b"".join(pack("<HBI",i,0,rd) for i,rd in named),b"",b"",s10)
    counts = (len(local),0,len(external),0,len(local),len(rows),0,len(named),0,0,len(shape_data))
    offs, where = [],46
    for count,b in zip(counts,sections):
        offs.extend((where,count))
        where += len(b)
    xs,ys=zip(*local)
    return (min(xs),min(ys),max(xs),max(ys)), pack("<23H",*offs,len(s10))+b"".join(sections)


def mp0(*pages):
    b = bytearray(114+28*len(pages))
    b[:len(c.HEADER)] = c.HEADER
    pack_into("<I",b,86,len(pages))
    pack_into("<4i",b,94,min(x[0][0] for x in pages),min(x[0][1] for x in pages),
              max(x[0][2] for x in pages),max(x[0][3] for x in pages))
    pack_into("<H",b,112,len(pages))
    pos = len(b)
    for n,(box,page) in enumerate(pages):
        pack_into("<4iIHH",b,114+n*24,*box,pos,len(page),len(page))
        b.extend(page)
        pos += len(page)
    return bytes(b)


def source_pair(*, alternate=False, wrong_rd=False, missing=False):
    a=(3600000,5000000)
    b=(3600010,5000001)
    head0=(0,0)
    head1=(1,0)
    m0=piece([a],[b],[(0,0,False,True,None,1)],[(0,17)])
    m1=piece([b],[a],[(0,0,True,False,None,1)],[(0,17 if not wrong_rd else 18)])
    m=mp0(m0,m1)
    # Source way order is descending ID; physical endpoints remain in ascending ID.
    src=(b'<osm><node id="50" lat="50" lon="36"/>'
         b'<node id="70" lat="50.00001" lon="36.00010"/>'
         b'<way id="90"><nd ref="70"/><nd ref="50"/></way></osm>')
    if alternate:
        src = src.replace(b"36.00010",b"36.00012")
    copies = [[0,0,[False,0],[True,0]],[1,0,[True,0],[False,0]]]
    if missing:
        copies = copies[:1]
    records = [[90,0,70,50,False,head0,head1,copies]]
    pins = dict(mp0=c.sha(m),source=c.sha(src),crosswalk_records=c.sha(c.compact(records)))
    s=dict(schema="mp0-physical-crosswalk-v1",release="NO_GO",address_inference=False,source_sha256=pins["source"],
           mp0_sha256=pins["mp0"],records_sha256=pins["crosswalk_records"],
           source_heads=2,physical_s5=2,logical_edges=1,reciprocal_pairs=1)
    cr=c.compact(dict(summary=s,records=records))
    pins["crosswalk"]=c.sha(cr)
    return m,src,cr,pins


def audit(data, **opts):
    return c.classify(data,profile="SYNTHETIC_UNIT_TEST",**opts)


class GeometryCensus(unittest.TestCase):
    def test_all_geometry_families_are_disjoint_explicit_and_counted(self):
        a=(3600000,5000000)
        b=(3600010,5000000)
        j=(3600020,5000002)
        k=(3600030,5000002)
        fixture=mp0(piece([a,b,b,j,k],[],[
            (0,1,False,False,None,1),
            (1,2,False,False,None,1),
            (2,3,False,False,[(2,2)],1),
            (3,3,False,False,[(1,5)],1),
            (3,4,False,False,[],1),
            (4,4,False,False,[(0,0)],1),
        ]))
        out=audit(fixture)
        self.assertEqual(out["physical_shape_families"],{
            "straight":1,"coincident_straight":1,"s10_open_polyline":1,
            "s10_closed_polyline":1,"s10_empty_entry":1,"s10_all_coincident":1,
        })
        self.assertEqual(out["counts"]["has_internal_vertices"],3)
        self.assertEqual(out["counts"]["xy_closed"],3)
        self.assertEqual(out["counts"]["closed_positive_geometry"],1)
        self.assertEqual(out["rounded_candidate_values"]["physical"],1)
        self.assertEqual(out["formula_in_observed_original_envelope_physical"],1)
        self.assertIsNone(out["source_bound_formula_in_observed_original_envelope_physical"])

    def test_reciprocal_source_geometry_in_ascending_node_order(self):
        m,s,cr,pins=source_pair()
        d=audit(m,source=s,crosswalk=cr,pins=pins)
        self.assertEqual(d["topology_on_wire"]["wire_unique_reciprocal_pairs"],1)
        self.assertEqual(d["topology_on_wire"]["confirmed_physical_copies"],2)
        self.assertEqual(d["source_crosswalk"]["logical_s5"],1)
        self.assertEqual(d["source_crosswalk"]["named_logical_occurrences"],1)
        self.assertFalse(d["canonical_h26_wire_read"])
        self.assertFalse(d["mp0_emitted"])

    def test_missing_reciprocal_raises_even_with_self_consistent_new_synthetic_pins(self):
        m,s,cr,pins=source_pair(missing=True)
        with self.assertRaisesRegex(ValueError,"missing its physical copies"):
            audit(m,source=s,crosswalk=cr,pins=pins)

    def test_reciprocal_name_drift_fails_independently_of_geometry(self):
        m,s,cr,pins=source_pair(wrong_rd=True)
        self.assertEqual(audit(m)["topology_on_wire"]["copy_payload_word_s7_or_candidate_disagreement"],2)
        with self.assertRaisesRegex(ValueError,"source copies disagree"):
            audit(m,source=s,crosswalk=cr,pins=pins)

    def test_wrong_exact_source_snap_fails_even_with_new_synthetic_pins(self):
        m,s,cr,pins=source_pair(alternate=True)
        with self.assertRaisesRegex(ValueError,"source snap"):
            audit(m,source=s,crosswalk=cr,pins=pins)

    def test_same_reciprocal_geometry_but_ambiguous_parallel_physical_copies(self):
        a=(3600000,5000000);b=(3600010,5000001)
        x=piece([a],[b],[(0,0,False,True,None,1),(0,0,False,True,None,1)])
        y=piece([b],[a],[(0,0,True,False,None,1)])
        q=audit(mp0(x,y))["topology_on_wire"]
        self.assertEqual(q["ambiguous_candidate_multiplicity"],3)
        self.assertEqual(q["wire_unique_reciprocal_pairs"],0)

    def test_empty_or_unowned_s10_detects_flags_instead_of_using_chord(self):
        a,b=(3600000,5000000),(3600010,5000001)
        box,data=piece([a,b],[],[(0,1,False,False,None,1)])
        changed=bytearray(data)
        p=c.le16(data,20)
        pack_into("<H",changed,p,0x8000)
        with self.assertRaisesRegex(ValueError,"without its S10"):
            audit(mp0((box,bytes(changed))))
        box,data=piece([a,b],[],[(0,1,False,False,[],1)])
        changed=bytearray(data)
        p=c.le16(data,20)
        pack_into("<H",changed,p,0)
        with self.assertRaisesRegex(ValueError,"unowned S10 entry"):
            audit(mp0((box,bytes(changed))))

    def test_short_not_clamped_and_original_near_tie(self):
        a=(3600000,5000000);b=(3600001,5000000)
        edge=c.PhysicalEdge(0,0,(0,1),1,(a,b),None)
        self.assertEqual(c.candidate(edge)[0::2],(2,"short_local_reader_only"))
        # Same integer displacement and mid-latitude as the established UK threshold.
        points=((0,5293658),(5,5293694))
        edge=c.PhysicalEdge(0,0,(0,1),1,points,None)
        w,gap,tier=c.candidate(edge)
        self.assertEqual(w,131)
        self.assertEqual(tier,"straight_observed_original_envelope")
        self.assertTrue(Decimal("6.57e-8") < gap < Decimal("6.59e-8"))
        rev=c.PhysicalEdge(0,0,(0,1),1,points[::-1],None)
        self.assertEqual(c.candidate(rev),(w,gap,tier))

    def test_two_reconstructed_payloads_and_json_are_byte_repeatable(self):
        m,s,cr,pins=source_pair()
        n=source_pair()
        self.assertEqual((m,s,cr,pins),n)
        self.assertEqual(c.compact(audit(m,source=s,crosswalk=cr,pins=pins)),
                         c.compact(audit(n[0],source=n[1],crosswalk=n[2],pins=n[3])))

    def test_production_h26_gate_never_accepts_synthetic_or_old_hash(self):
        with TemporaryDirectory() as x:
            p=Path(x)/"SYNTHETIC.MP0"
            p.write_bytes(source_pair()[0])
            cmd=[sys.executable,"-B",str(Path(c.__file__)),"--mp0",str(p)]
            status=subprocess.run(cmd,check=False,capture_output=True,text=True)
            self.assertEqual(status.returncode,2)
            self.assertIn("not the exact H26",status.stderr)
            self.assertFalse(status.stdout)
            self.assertEqual(p.read_bytes(),source_pair()[0])


if __name__=="__main__":
    unittest.main()

