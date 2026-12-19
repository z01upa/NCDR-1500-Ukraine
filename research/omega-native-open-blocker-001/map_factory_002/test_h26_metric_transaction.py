"""Controls on a self-authored two-parcel graph (not H6, H26, or a usable map)."""
from __future__ import annotations

from pathlib import Path
import json
from struct import pack, pack_into
from tempfile import TemporaryDirectory
from unittest import TestCase, main
from unittest.mock import patch
import zlib

from h26_metric_readback import KOSMICHNA_KEY, MARKER, audit, canon, model, parse_mp0, sha
from h26_metric_transaction import atomic_stage, exclusive_rename, read_baseline, unzip_logical

X=(3600000,3600001,3600021,3600100,3600180)
Y=5000000
SRC=("<osm version='0.6'>"+
    "".join(f"<node id='{i}' version='1' lon='{x/100000:.5f}' lat='50.00000'/>"
            for i,x in enumerate(X,10))+
    "<way id='150' version='7'>"+"".join(f"<nd ref='{i}'/>" for i in range(10,15))+"</way></osm>").encode()
COUNTS=dict(parcels=2,logical_s5=4,physical_s5=5,source_heads=5,reciprocal_pairs=1,
            physical_s7=3,logical_s7=2,reciprocal_s7=1)
RD_COUNT=3


def _xy(ticks):
    # One absolute S0/S2 run per coordinate. S2 inputs are distinct.
    return b"".join(pack("<Hii",0,x,Y) for x in ticks)


def _raw(local,foreign,pairs,s7,lenwords,*,flag_shape=False,opaque=0x01020304):
    heads=[[] for _ in local]
    edges=[]
    for e,((fa,a),(fb,b)) in enumerate(pairs):
        flags=(0x1000 if fa else 0) | (0x2000 if fb else 0)
        if flag_shape and e==0:
            flags|=0x8000
        edges.append(pack("<HIHHI",flags,opaque,a,b,lenwords[e]))
        if not fa:
            heads[a].append((e,0))
        if not fb:
            heads[b].append((e,1))
    h4=b"".join(pack("<BB4H",len(refs)|sum(s<<(4+j) for j,(_,s) in enumerate(refs)),0,
        *([i for i,_ in refs]+[0]*(4-len(refs)))) for refs in heads)
    s=[_xy(local),b"",_xy(foreign),b"",h4,b"".join(edges),b"",
       b"".join(pack("<HBI",e,0,rd) for e,rd in s7),b"",b"",b""]
    n=[len(local),0,len(foreign),0,len(local),len(edges),0,len(s7),0,0,0]
    o,descriptor=46,bytearray()
    for i,(part,count) in enumerate(zip(s,n,strict=True)):
        descriptor.extend(pack("<HH",o,count))
        o+=len(part)
    descriptor.extend(pack("<H",0))
    return bytes(descriptor)+b"".join(s)


P0=((False,0),(False,1)),((False,1),(False,2)),((False,2),(True,0))
P1=((True,0),(False,0)),((False,0),(False,1))


def fixture_raw(lengths=((1,1,1),(1,1)),**extra):
    # Physical pair (p0,e2)/(p1,e0) shares the same source identity.
    return (_raw(X[:3],(X[3],),P0,((0,1),(2,2)),lengths[0],**extra),
            _raw(X[3:],(X[2],),P1,((0,2),),lengths[1]))


def image(raws,*,aux=0,declare=False,equal_raw=True):
    n=len(raws)
    assert n==2
    payload=bytearray()
    desc=[]
    boxes=((X[0],Y,X[2],Y),(X[3],Y,X[4],Y))
    for p,raw in enumerate(raws):
        span=zlib.compress(raw,9)
        if p==1 and equal_raw or len(span)>=len(raw):
            span=raw
        desc.append(pack("<iiiiIHH",*boxes[p],114+28*n+len(payload),len(raw),len(span)))
        payload.extend(span)
    head=bytearray(114)
    head[:len(MARKER)]=MARKER
    pack_into("<II4i",head,86,n,len(payload) if declare else 0,X[0],Y,X[-1],Y)
    pack_into("<H",head,112,n)
    return bytes(head)+b"".join(desc)+bytes([aux])+bytes(4*n-1)+payload


def ledger(mp0):
    heads=((0,0),(0,1),(0,2),(1,0),(1,1))
    copies=([(0,0,*P0[0])],[(0,1,*P0[1])],[(0,2,*P0[2]),(1,0,*P1[0])],[(1,1,*P1[1])])
    rows=[[150,i,i+10,i+11,True,heads[i],heads[i+1],copies[i]] for i in range(4)]
    return canon(dict(summary=dict(schema="mp0-physical-crosswalk-v1",source_sha256=sha(SRC),
                mp0_sha256=sha(mp0),logical_edges=4,source_heads=5,physical_s5=5,reciprocal_pairs=1,
                records_sha256=sha(canon(rows)),release="NO_GO",address_inference=False),records=rows))+b"\n"


def pins(old,cross):
    return {"source":sha(SRC),"mp0":sha(old),"crosswalk":sha(cross)}


class IndependentAuditor(TestCase):
    def setUp(self):
        self.old=image(fixture_raw())
        self.cross=ledger(self.old)
        self.lengths=((2,47,185),(185,188))
        self.new=image(fixture_raw(self.lengths),equal_raw=False)

    def a(self,before=None,after=None,repeat=None,cross=None):
        old=self.old if before is None else before
        cross=self.cross if cross is None else cross
        new=self.new if after is None else after
        repeat=new if repeat is None else repeat
        return audit(SRC,old,new,cross,repeat,exact_h26=False,
                     pins=pins(old,cross),counts=COUNTS,rd_count=RD_COUNT)

    def test_wire_author_lengths_and_both_storage_modes(self):
        good,rebound,rows=self.a()
        physical=[r[3] for r in rows]
        self.assertEqual(physical,[2,47,185,185,188])
        self.assertEqual(good["counts"],COUNTS)
        self.assertEqual(good["straight_physical"],5)
        self.assertEqual(good["exact_word_2_physical"],1)
        self.assertEqual(good["overflows"],0)
        self.assertEqual(good["release"],"NO_GO")
        self.assertFalse(good["exact_h26_inputs"])
        c1,c2=json.loads(self.cross),json.loads(rebound)
        self.assertEqual(c1["records"],c2["records"])
        self.assertEqual(c2["summary"]["mp0_sha256"],sha(self.new))
        c2["summary"]["mp0_sha256"]=c1["summary"]["mp0_sha256"]
        self.assertEqual(c1,c2)

    def test_actual_writer_kernel_versus_separate_decimal_wire_readback(self):
        # Frozen MF001 preflight obtains its own source WGS84 and float candidate;
        # actual MF002 writer kernel changes bytes; this module uses neither decoder.
        from h26_metric_writer import _rewrite_verified, get_reader, inverse_function, preflight, READER
        read=get_reader(READER)
        expected={x:y for x,y in COUNTS.items() if x not in ("logical_s7","reciprocal_s7")}
        receipt,rows=preflight(SRC,self.old,self.cross,read,inverse_function("libproj.so.25"),
                               pins=pins(self.old,self.cross),expected=expected)
        alpha,s,r=_rewrite_verified(self.old,read,receipt,rows)
        again,s2,r2=_rewrite_verified(self.old,read,receipt,rows)
        self.assertEqual((alpha,s,r),(again,s2,r2))
        p,c,wire=self.a(after=alpha,repeat=again)
        self.assertEqual([x[3] for x in wire],[q[-2] for q in r])
        self.assertTrue(p["no_change_outside_s5_length_in_decoded_payload"])
        self.assertEqual(s["independent_s5_words_read_back"],5)
        self.assertFalse(p["installable"])

    def test_wrong_candidate_or_reciprocal_rejected_even_when_repeat_matches(self):
        for values in (((2,47,184),(185,188)),((2,47,185),(185,187)),((1,47,185),(185,188))):
            with self.subTest(values=values),self.assertRaisesRegex(ValueError,"recomputed word"):
                self.a(after=image(fixture_raw(values)))

    def test_future_curved_shape_fails_closed(self):
        with self.assertRaisesRegex(ValueError,"shaped"):
            self.a(after=image(fixture_raw(self.lengths,flag_shape=True)))

    def test_foreign_s5_metadata_changed(self):
        with self.assertRaisesRegex(ValueError,"differs outside"):
            self.a(after=image(fixture_raw(self.lengths,opaque=0x01234567)))

    def test_extra_compressed_or_file_bytes(self):
        with self.assertRaises(ValueError):
            self.a(after=self.new+b"trailing")

    def test_region_plus64_and_auxiliary_raw_catalogue_unchanged(self):
        q=bytearray(self.new)
        q[64]=1
        with self.assertRaises(ValueError):
            self.a(after=bytes(q))
        with self.assertRaisesRegex(ValueError,"auxiliary"):
            self.a(after=image(fixture_raw(self.lengths),aux=1))

    def test_bad_extent_does_not_reach_geometry(self):
        a=bytearray(self.new)
        pack_into("<I",a,114+16,171)
        with self.assertRaisesRegex(ValueError,"bad extent"):
            parse_mp0(bytes(a),RD_COUNT)

    def test_recompressed_declared_extent_preserved_in_generic_case_only(self):
        old=image(fixture_raw(),declare=True)
        cross=ledger(old)
        alpha=image(fixture_raw(self.lengths),declare=True,equal_raw=False)
        cert,_,_=self.a(before=old,after=alpha,cross=cross)
        self.assertFalse(cert["plus90_preserved_as_zero"])
        with self.assertRaisesRegex(ValueError,"forbidden MP0 header"):
            self.a(before=old,after=self.new,cross=cross)

    def test_incorrect_repeat_and_pins_prohibit_fake_production(self):
        with self.assertRaisesRegex(ValueError,"repeat bytes"):
            self.a(repeat=self.old)
        with self.assertRaisesRegex(ValueError,"exact selected"):
            audit(SRC,self.old,self.new,self.cross,self.new)

    def test_rehashed_crosswalk_wrong_source_ordinal_rejected(self):
        x=json.loads(self.cross)
        x["records"][0][1]=1
        x["summary"]["records_sha256"]=sha(canon(x["records"]))
        trace=canon(x)+b"\n"
        with self.assertRaisesRegex(ValueError,"adjacent source"):
            self.a(cross=trace)

    def test_provenance_uses_historical_full_way_geometry_and_tag_fingerprints(self):
        _,_,rows=self.a()
        geom=sha(canon([[i,100*x,100*Y] for i,x in enumerate(X,10)]))
        tags=sha(canon([]))
        ident=sha(canon([150,7,0,10,11,geom,tags]))
        self.assertEqual(rows[0][2],ident)
        self.assertNotEqual(rows[0][2],sha(canon([150,7,0,10,11])))

    def test_h26_control_wire_key_uses_twelve_ordinal_bits(self):
        self.assertEqual(KOSMICHNA_KEY,(80,24))
        self.assertEqual((KOSMICHNA_KEY[0]<<12)|KOSMICHNA_KEY[1],0x00050018)

    def test_model_boundaries(self):
        self.assertEqual(model((3600000,5000000),(3600001,5000000))[0],2)
        self.assertEqual(model((3600001,5000000),(3600000,5000000))[0],2)
        self.assertEqual(model((3600000,5000000),(3600000,5000001))[0],4)
        with self.assertRaisesRegex(ValueError,"degenerate"):
            model((10,10),(10,10))
        with self.assertRaisesRegex(ValueError,"beyond calibrated"):
            model((0,100000),(373772,100000))


class StageControls(TestCase):
    def test_atomic_disabled_stage_readback_and_no_overwrite(self):
        with TemporaryDirectory() as d:
            p=Path(d)/"TEST.NON_DRIVABLE"
            files={"disabled/S5.NON_DRIVABLE.MP0.lab":b"test","proof/READBACK.json":b"{}\n"}
            atomic_stage(p,files)
            self.assertEqual({str(q.relative_to(p)):q.read_bytes() for q in p.rglob("*") if q.is_file()},files)
            with self.assertRaisesRegex(ValueError,"overwrite"):
                atomic_stage(p,{"replacement.txt":b"bad"})
            self.assertEqual((p/"disabled/S5.NON_DRIVABLE.MP0.lab").read_bytes(),b"test")

    def test_schedule_collision_does_not_replace_existing_empty_directory(self):
        with TemporaryDirectory() as d:
            src,dst=(Path(d)/k for k in ("source","dest"))
            src.mkdir()
            (src/"mark").write_bytes(b"x")
            dst.mkdir()
            with self.assertRaises(FileExistsError):
                exclusive_rename(src,dst)
            self.assertTrue((src/"mark").exists())
            self.assertEqual(list(dst.iterdir()),[])

    def test_failed_readback_cleanup_and_no_visibility(self):
        with TemporaryDirectory() as d:
            p=Path(d)/"BLOCK.NON_DRIVABLE"
            with patch("h26_metric_transaction.read_regular", return_value=b"corrupted"):
                with self.assertRaisesRegex(ValueError,"readback"):
                    atomic_stage(p,{"proof/A.json":b"{}\n"})
            self.assertEqual(list(Path(d).iterdir()),[])

    def test_no_unsafe_output_or_mutable_baseline_manifest(self):
        with TemporaryDirectory() as d:
            d=Path(d)
            with self.assertRaisesRegex(ValueError,"unsafe"):
                atomic_stage(d/"PATH.NON_DRIVABLE",{"../../out":b"x"})
            with self.assertRaisesRegex(ValueError,"fresh"):
                atomic_stage(d/"ACTIVE",{"out":b"x"})
            p=d/"H26-LAB-MANIFEST.json"
            p.write_bytes(b'{"physical_files":8}')
            with self.assertRaisesRegex(ValueError,"pinned"):
                read_baseline(d,p)

    def test_zip1_offsets_and_eof(self):
        a=b"x"*3000
        s=zlib.compress(a)
        raw=pack("<4sIIIII",b"zip\x01",3072,len(a),len(s),24,24+len(s))+s
        self.assertEqual(unzip_logical(raw),(a,1))
        with self.assertRaises(ValueError):
            unzip_logical(raw+b"!")
        with self.assertRaises(ValueError):
            unzip_logical(raw[:-1])


if __name__=="__main__":
    main()
