"""Byte-writing controls using only authored fixtures. Never claim H26 recovery."""
from __future__ import annotations

from contextlib import redirect_stderr
import io
import json
from pathlib import Path
import random
import struct
import sys
import tempfile
import unittest
import zlib

import h26_metric_writer as writer
from h26_accept import graph
from h26_metric_preflight import READER, canon, get_reader, inverse_function, preflight, sha

F, T = False, True
LAB_MARKER = b"(*$SIEMENS&^)NO_GO"
LAYOUT = struct.Struct("<iiiiIHH")


def raw_parcel(local, foreign, ends, named, *, original_word=1, shape=False, shaped_bit=False):
    """Small independent synthetic wire generator; no source release or roadmap."""
    s0 = b"".join(struct.pack("<Hii",0,*xy) for xy in local)
    s2 = b"".join(struct.pack("<Hii",0,*xy) for xy in foreign)
    incidences = [[] for _ in local]
    s5 = bytearray()
    for e, pair in enumerate(ends):
        flags = (4 << 3) | (0x8000 if shaped_bit else 0)
        for side, (foreign_end, k) in enumerate(pair):
            if foreign_end:
                flags |= 0x1000 << side
            else:
                incidences[k].append((side,e))
        s5.extend(struct.pack("<HHBBHHI", flags, 0, 255, 255, pair[0][1], pair[1][1], original_word))
    s4 = bytearray()
    for end in incidences:
        mask = len(end) | sum(side << (slot+4) for slot, (side,_) in enumerate(end))
        s4.extend(struct.pack("<BB4H",mask,0,*([e for _,e in end] + [0]*(4-len(end)))))
    s7 = b"".join(struct.pack("<HBI",e,0,rd) for e,rd in named)
    s10 = b"\x01\x00\xfe\xff" if shape else b""
    sections = (s0,b"",s2,b"",bytes(s4),bytes(s5),b"",s7,b"",b"",s10)
    ns = (len(local),0,len(foreign),0,len(local),len(ends),0,len(named),0,0,int(shape))
    head = bytearray()
    at = 46
    for s,n in zip(sections,ns,strict=True):
        head.extend(struct.pack("<HH",at,n)); at += len(s)
    head.extend(struct.pack("<H",len(s10)))
    return bytes(head)+b"".join(sections)


def container(raws, xy, order=None, *, report_span=False, leave_first_raw=False):
    n = len(raws)
    if order is None:
        order = list(range(n))
    h = bytearray(114)
    h[:18] = LAB_MARKER
    struct.pack_into("<I",h,86,n)
    struct.pack_into("<H",h,112,n)
    x,y=zip(*(value for group in xy for value in group))
    struct.pack_into("<iiii",h,94,min(x),min(y),max(x),max(y))
    offset = 114+28*n
    rows, out, parts = [None]*n, bytearray(), []
    for p in order:
        raw=raws[p]
        c=zlib.compress(raw,1)
        c = c if len(c)<len(raw) and not (p == 0 and leave_first_raw) else raw
        x,y=zip(*xy[p])
        rows[p]=LAYOUT.pack(min(x),min(y),max(x),max(y),offset,len(raw),len(c))
        parts.append(c)
        offset+=len(c)
    if report_span:
        struct.pack_into("<I",h,90,offset-114-28*n)
    out.extend(h)
    out.extend(b"".join(rows))
    out.extend(bytes(4*n))
    return bytes(out)+b"".join(parts)


def canonical_fixture(report_span=False, *, missing_copy=False, right_rd=42, shape=False,
                      shaped_bit=False, original_word=1):
    xyz=((1000,4500000),(1001,4500000),(1026,4500001),(1027,4500001),
         (2000,5000000),(2001,5000000))
    pxy=(xyz[:2],xyz[2:4],xyz[4:])
    s = [f'<node id="{i+10}" lon="{x/100000:.5f}" lat="{y/100000:.5f}"/>'
         for i,(x,y) in enumerate(xyz)]
    s += ['<way id="100"><nd ref="10"/><nd ref="11"/><nd ref="12"/><nd ref="13"/></way>',
          '<way id="101"><nd ref="14"/><nd ref="15"/></way>']
    source = ("<osm>"+"".join(s)+"</osm>").encode("ascii")
    raw = [
        raw_parcel(pxy[0],[xyz[2]],[((F,0),(F,1)),((F,1),(T,0))],[(1,42)],
                   original_word=original_word, shape=shape, shaped_bit=shaped_bit),
        raw_parcel(pxy[1],[xyz[1]],[((T,0),(F,0)),((F,0),(F,1))],[(0,right_rd)],
                   original_word=original_word),
        raw_parcel(pxy[2],[],[((F,0),(F,1))],[],original_word=original_word)
    ]
    mp0=container(raw,pxy,[2,0,1],report_span=report_span,leave_first_raw=True)
    rec = [
       [100,0,10,11,T,[0,0],[0,1],[[0,0,[F,0],[F,1]]]],
       [100,1,11,12,T,[0,1],[1,0],[[0,1,[F,1],[T,0]]] +
        ([] if missing_copy else [[1,0,[T,0],[F,0]]])],
       [100,2,12,13,T,[1,0],[1,1],[[1,1,[F,0],[F,1]]]],
       [101,0,14,15,T,[2,0],[2,1],[[2,0,[F,0],[F,1]]]],
    ]
    counts=dict(parcels=3,source_heads=6,logical_s5=4,physical_s5=5,reciprocal_pairs=1,physical_s7=2)
    cw,pins=_bind(source,mp0,rec,counts)
    return source,mp0,cw,pins,counts


def _bind(source, mp0, records, counts):
    pins=dict(source=sha(source),mp0=sha(mp0))
    summary=dict(schema="mp0-physical-crosswalk-v1",source_sha256=pins["source"],
                 mp0_sha256=pins["mp0"],records_sha256=sha(canon(records)),
                 source_heads=counts["source_heads"],logical_edges=counts["logical_s5"],
                 physical_s5=counts["physical_s5"],reciprocal_pairs=counts["reciprocal_pairs"],
                 release="NO_GO",address_inference=False)
    cw=canon(dict(summary=summary,records=records))+b"\n"
    pins["crosswalk"]=sha(cw)
    return cw,pins


def max_width_fixture():
    # For n=1900 heads, 1899 adjacent edges, and 129 S7 rows:
    # 46 + 10*n(S0) + 10*n(S4) + 14*1899(S5) + 7*129(S7) == 65535.
    n=1900
    xyz=tuple((100000+i,5000000) for i in range(n))
    raw=raw_parcel(xyz,[],[((F,i),(F,i+1)) for i in range(n-1)],
                   [(i,i) for i in range(129)])
    assert len(raw)==65535
    s = [f'<node id="{i+1}" lon="{x/100000:.5f}" lat="{y/100000:.5f}"/>'
         for i,(x,y) in enumerate(xyz)]
    nd="".join(f'<nd ref="{i+1}"/>' for i in range(n))
    source=("<osm>"+"".join(s)+f'<way id="10001">{nd}</way></osm>').encode()
    mp0=container([raw],[xyz],report_span=True)
    rec=[[10001,i,i+1,i+2,T,[0,i],[0,i+1],[[0,i,[F,i],[F,i+1]]]] for i in range(n-1)]
    counts=dict(parcels=1,source_heads=n,logical_s5=n-1,physical_s5=n-1,reciprocal_pairs=0,
                physical_s7=129)
    cw,pins=_bind(source,mp0,rec,counts)
    return source,mp0,cw,pins,counts


def prepare(fixture, reader, distance):
    s,m,c,pin,count=fixture
    report,rows=preflight(s,m,c,reader,distance,pins=pin,expected=count)
    return m,report,rows


def check_raw_without_writer(before, after):
    """Literal LE32 and zlib readback, separate from writer's graph verification."""
    n = int.from_bytes(before[86:90],"little")
    assert before[:90] == after[:90] and before[94:114] == after[94:114]
    old_data=[]
    new_data=[]
    for p in range(n):
        _,_,_,_,a,na,ca=LAYOUT.unpack_from(before,114+24*p)
        _,_,_,_,b,nb,cb=LAYOUT.unpack_from(after,114+24*p)
        assert na==nb
        assert before[114+24*p:130+24*p] == after[114+24*p:130+24*p]
        data_a=before[a:a+ca]; data_b=after[b:b+cb]
        u=data_a if na==ca else zlib.decompress(data_a)
        v=data_b if nb==cb else zlib.decompress(data_b)
        assert len(u)==len(v)==na
        sl=int.from_bytes(u[20:22],"little"); ne=int.from_bytes(u[22:24],"little")
        restore=bytearray(v)
        for e in range(ne):
            w=sl+14*e+10
            old_data.append(int.from_bytes(u[w:w+4],"little"))
            new_data.append(int.from_bytes(v[w:w+4],"little"))
            restore[w:w+4]=u[w:w+4]
        assert bytes(restore)==u
    return old_data,new_data


class MetricWriter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reader=staticmethod(get_reader(READER))
        cls.distance=staticmethod(inverse_function("libproj.so.25"))

    def draft(self,f=None):
        m,r,rows=prepare(canonical_fixture() if f is None else f,self.reader,self.distance)
        return m,writer._rewrite_verified(m,self.reader,r,rows)

    def test_only_s5_width_changes_and_values_unclamped(self):
        before,(after,r,rows)=self.draft()
        self.assertEqual(check_raw_without_writer(before,after),([1]*5,[3,65,65,3,2]))
        self.assertEqual(r["candidate_word_2_count"],1)
        self.assertEqual(r["candidate_word_3_count"],2)
        self.assertEqual(r["evidence_by_physical_copy"],{writer.SHORT:3,writer.SUPPORTED:2})
        self.assertTrue(all(x[9] is None for x in rows)) # not claiming stock acceptance
        self.assertEqual([r[-2] for r in rows],[3,65,65,3,2])
        self.assertEqual(r["input_plus90"],r["output_plus90"])
        self.assertEqual(before[64:84],after[64:84])
        self.assertGreater(r["stored_size_changes"],0)

    def test_physical_order_and_nonzero_synthetic_extent(self):
        before,(after,info,_)=self.draft(canonical_fixture(True))
        self.assertEqual(sorted(range(3),key=lambda p:LAYOUT.unpack_from(after,114+24*p)[4]),[2,0,1])
        self.assertEqual(info["output_plus90"],len(after)-(114+28*3))
        self.assertNotEqual(info["input_plus90"],info["output_plus90"])
        self.assertEqual(check_raw_without_writer(before,after)[1],[3,65,65,3,2])

    def test_exact_uint16_raw_boundary_no_overflow(self):
        before,(after,r,rows)=self.draft(max_width_fixture())
        self.assertEqual((r["max_raw_bytes"],r["min_raw_headroom"]),(65535,0))
        self.assertEqual(r["raw_overflow_count"],0)
        self.assertEqual(len(rows),1899)
        self.assertEqual(check_raw_without_writer(before,after),([1]*1899,[2]*1899))

    def test_incompressible_ushort_byte_payload_stays_raw(self):
        raw=random.Random(401).randbytes(65535)
        self.assertGreater(len(zlib.compress(raw,9)),len(raw))
        self.assertEqual(writer._pack_parcel(raw),raw)
        with self.assertRaisesRegex(ValueError,"outside ushort"):
            writer._pack_parcel(raw+b"0")

    def test_two_same_process_fixture_compiles(self):
        self.assertEqual(self.draft(),self.draft())

    def test_stale_preflight_candidate_digest_rejected(self):
        m,r,rows=prepare(canonical_fixture(),self.reader,self.distance)
        rows[0][8]=4
        with self.assertRaisesRegex(ValueError,"stale preflight"):
            writer._rewrite_verified(m,self.reader,r,rows)

    def test_rehashed_fake_candidate_rejected_on_wire_xy(self):
        m,r,rows=prepare(canonical_fixture(),self.reader,self.distance)
        rows[0][8]=4
        r["detached_private_rows_sha256"]=sha(canon(rows))
        with self.assertRaisesRegex(ValueError,"decoded physical XY"):
            writer._rewrite_verified(m,self.reader,r,rows)

    def test_duplicate_and_missing_candidate_rejected(self):
        m,r,rows=prepare(canonical_fixture(),self.reader,self.distance)
        duplicate=[*rows[1:],rows[1]]
        r["detached_private_rows_sha256"]=sha(canon(duplicate))
        with self.assertRaisesRegex(ValueError,"nonunique"):
            writer._rewrite_verified(m,self.reader,r,duplicate)
        missing=rows[:-1]
        r["detached_private_rows_sha256"]=sha(canon(missing))
        with self.assertRaisesRegex(ValueError,"partial"):
            writer._rewrite_verified(m,self.reader,r,missing)

    def test_shape_flag_and_shape_payload_abort_before_encoding(self):
        for kw in (dict(shaped_bit=True),dict(shape=True)):
            self.assertRaises(ValueError,self.draft,canonical_fixture(**kw))

    def test_lost_reciprocal_and_rd_drift_abort(self):
        self.assertRaises(ValueError,self.draft,canonical_fixture(missing_copy=True))
        with self.assertRaisesRegex(ValueError,"reciprocal copies disagree"):
            self.draft(canonical_fixture(right_rd=43))

    def test_placeholder_is_not_copied_or_bound_as_native_proof(self):
        with self.assertRaisesRegex(ValueError,"placeholder profile"):
            self.draft(canonical_fixture(original_word=2))
        with self.assertRaisesRegex(ValueError,"unchanged placeholder"):
            writer._candidate((0,7500000),(1,7500000),1)
        with self.assertRaisesRegex(ValueError,"displacement envelope"):
            writer._candidate((0,5000000),(373772,5000000),1000)
        m,r,rows=prepare(canonical_fixture(),self.reader,self.distance)
        rows[0][9]=3
        r["detached_private_rows_sha256"]=sha(canon(rows))
        with self.assertRaisesRegex(ValueError,"claimed native word"):
            writer._rewrite_verified(m,self.reader,r,rows)

    def test_cli_h26_boundary_no_output_even_with_synthetic_rehash(self):
        s,m,c,_,_=canonical_fixture()
        with tempfile.TemporaryDirectory() as d:
            q=Path(d)
            paths=[q/"synthetic.osm",q/"synthetic.NON_DRIVABLE.MP0.lab",q/"synthetic.crosswalk.json"]
            for path,b in zip(paths,[s,m,c],strict=True):
                path.write_bytes(b)
            with redirect_stderr(io.StringIO()) as err:
                self.assertEqual(writer.main([*map(str,paths),str(q/"TARGET")]),2)
            self.assertIn("wrong frozen H26 inputs",err.getvalue())
            self.assertFalse((q/"TARGET").exists())

    def test_dedicated_stage_no_overwrite_or_follow_symlink(self):
        _,(b,_,rows)=self.draft()
        with tempfile.TemporaryDirectory() as d:
            q=Path(d)/"LAB"
            receipt=dict(scope="SYNTHETIC_STAGING_CONTROL_ONLY",release="NO_GO")
            writer._stage(q,b,receipt,rows)
            self.assertEqual((q/writer.MP0_NAME).read_bytes(),b)
            with self.assertRaisesRegex(ValueError,"existing"):
                writer._stage(q,b"invalid",receipt,[])
            symlink=Path(d)/"alias"
            symlink.symlink_to(q, target_is_directory=True)
            with self.assertRaisesRegex(ValueError,"existing"):
                writer._stage(symlink,b"other",receipt,[])
            self.assertEqual((q/writer.MP0_NAME).read_bytes(),b)


def build_synthetic_directory(out):
    """Separate explicit test entry point. Never accepts supplied H26 inputs."""
    r=get_reader(READER);d=inverse_function("libproj.so.25")
    s,m,c,_,_=canonical_fixture()
    before,pre,rows=prepare(canonical_fixture(),r,d)
    after,verify,proof=writer._rewrite_verified(before,r,pre,rows)
    old,new=check_raw_without_writer(before,after)
    _,raw,_=graph(after,r)
    actual_keys=[]
    for p,(_,g) in enumerate(raw):
        for e,edge in enumerate(g["edges"]):
            actual_keys.append({"parcel":p,"ordinal":e,"key":f"0x{((p<<12)|e):08x}",
                                "flags":edge["flags"],"word":edge["length_word"],
                                "xy":[g["secondary" if f else "coordinates"][i] for f,i in edge["ends"]]})
    receipt=dict(scope="SYNTHETIC_WRITER_INDEPENDENT_READBACK_CONTROL_NOT_H26_NOT_OEM",
                 release="NO_GO",drivable=False,native_accepted=False,installable=False,
                 input_sha256=sha(before),output_sha256=sha(after),source_sha256=sha(s),
                 crosswalk_sha256=sha(c),source_preflight_sha256=sha(canon(pre)),
                 _note="Integer grid, not road or address data.", old_words=old, new_words=new,
                 keys=actual_keys,checks=verify)
    out.mkdir(mode=0o700)
    for n,b in (("WRITER-SYNTHETIC-BASE.NON_DRIVABLE.MP0.lab",before),
                ("WRITER-SYNTHETIC-NEW.NON_DRIVABLE.MP0.lab",after),
                ("WRITER-SYNTHETIC-SOURCE.osm",s),("WRITER-SYNTHETIC-CROSSWALK.json",c),
                ("WRITER-SYNTHETIC-RECEIPT.json",json.dumps(receipt,indent=2,sort_keys=True).encode()+b"\n")):
        (out/n).write_bytes(b)
    return receipt


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--emit-synthetic":
        print(json.dumps(build_synthetic_directory(Path(sys.argv[2])),indent=2,sort_keys=True))
    else:
        unittest.main()

