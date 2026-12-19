from pathlib import Path
from struct import pack,pack_into
from tempfile import TemporaryDirectory
from unittest import TestCase
import zlib

from resource_coherence import (
    CL,KEY_OFFSETS,N,author_archive,detached_probes,fixed,intersections,poi_links,
    search_links,sha,stock_meta,zip1,
)


def table(code,n,body,kind="total"):
    h = bytearray(94)
    pack_into("<HII",h,84,code,n,len(body)+94*(kind=="total"))
    return bytes(h)+body


def search_bundle():
    ct = N.pack(0,1,2,0,2)+N.pack(ord("A"),0,0,0,1)+N.pack(ord("B"),0,0,1,1)
    rt = pack("<III",0,0,1)+N.pack(0,0,0,0,1)+pack("<III",1,1,1)+N.pack(0,0,0,0,1)
    road = lambda k: pack("<I3x46s8x",k,b"X")
    rd = b"".join(pack("<IIiiii36s",i,0,0,0,1,1,b"X") for i in (0,1))
    return dict(CT=table(20,3,ct),RT=table(22,0,rt),CL=table(19,2,CL.pack(0,b"A",0)+CL.pack(1,b"B",26)),
                RL=table(21,2,road(0)+road(1)),RD=table(4,2,rd))


def fake_pdx(*,bucket=0,key=0,label=b"REF"):
    wire = b"POI\0\0"+pack(">II",0,key)+label+b"\0\0"+bytes(20)
    i1,data1=158,170
    top=pack(">6i10I",*(0,)*8,1,i1,1,data1,0,data1+len(wire),0,data1+len(wire))
    p=bytearray(94);pack_into("<H",p,84,26)
    return bytes(p)+top+pack(">III",bucket,1,0)+wire


def fake_il(targets=(0,2)):
    body=b"".join(pack("<II3x",i,4)+b"TEST\0" for i in targets)
    return table(20,len(targets),body,"body")


def fake_iof(off=94):
    body=pack("<IH",0,0x8002)+pack("<IH",off,2)+pack("<IH",0,0x8000)
    return table(21,3,body,"body")


def zipped(raw,packed=None,maxsize=None):
    q=zlib.compress(raw) if packed is None else packed
    return pack("<4s5I",b"zip\1",3072,len(raw),len(q) if maxsize is None else maxsize,24,24+len(q))+q


class CoherenceTests(TestCase):
    def test_region_code_is_db_not_area(self):
        z=b"bnl = 10.1/DB 0123 18207184 "+50*b"1"
        t=b"Area: unrelated\r\ndb: BNL(other)\r\nVersion:444.23.940.82\r\nVolume:CD_7184\r\n"
        self.assertEqual(stock_meta(t,z)["token"],b"BNL44423940.82")

    def test_wrong_zone_serial_rejected_even_same_modes(self):
        z=b"bnl = 10.1/DB 0123 18207188 "+50*b"1"
        with self.assertRaisesRegex(ValueError,"region or serial"):
            stock_meta(b"db:BNL\nVersion:444.23.940.82\nVolume:CD_7184",z)

    def test_duplicate_toc_field_rejected(self):
        with self.assertRaisesRegex(ValueError,"duplicate TOC"):
            stock_meta(b"db: A\ndb: B",b"")

    def test_stored_stock_page_is_not_authored_page(self):
        b=b"a"*200
        self.assertEqual(zip1(zipped(b,b)),(b,1))
        with self.assertRaisesRegex(ValueError,"outside authored"):
            zip1(zipped(b,b),author=True)

    def test_authored_zip1_max_and_end_required(self):
        b=b"A"*200
        self.assertEqual(zip1(zipped(b),author=True),(b,1))
        with self.assertRaisesRegex(ValueError,"span maximum"):
            zip1(zipped(b,maxsize=999),author=True)
        with self.assertRaisesRegex(ValueError,"block boundary"):
            zip1(zipped(b,zlib.compress(b)+b"\0"),author=True)

    def test_archive_must_be_exact(self):
        with TemporaryDirectory() as d:
            p=Path(d)/"lookalike.zip";p.write_bytes(b"not pinned")
            with self.assertRaisesRegex(ValueError,"wrong frozen"):
                author_archive(p)

    def test_iof_uses_body_not_file_size_metadata(self):
        self.assertEqual(fixed("IOF",fake_iof()),3)
        with self.assertRaisesRegex(ValueError,"fixed extent"):
            fixed("IOF",table(21,1,pack("<IH",0,0x8000)))

    def test_explicit_il_can_read_without_numeric_address_assumption(self):
        z=intersections(fake_iof(),fake_il(),3)
        self.assertEqual(z["explicit_targets_in_rd"],2)
        self.assertEqual(z["implicit_owners"],2)

    def test_il_invalid_pointer_and_target_fail_closed(self):
        with self.assertRaisesRegex(ValueError,"not matching"):
            intersections(fake_iof(off=95),fake_il(),3)
        with self.assertRaisesRegex(ValueError,"does not resolve"):
            intersections(fake_iof(),fake_il((0,3)),3)

    def test_authored_search_city_binding_required(self):
        d=search_bundle()
        r=search_links(d,[b"A",b"B"],author=True)
        self.assertEqual(r["authored_rd_resolved_via_exact_city_and_street"],2)
        self.assertEqual(r["authored_same_stem_cross_city"],1)
        # Repoint city A's RL row to the valid city B RD with identical name.
        rl=bytearray(d["RL"]);pack_into("<I",rl,94,1)
        with self.assertRaisesRegex(ValueError,"cross-city"):
            search_links(d|{"RL":bytes(rl)},[b"A",b"B"],author=True)

    def test_pdx_range_and_label_can_both_false_match(self):
        o=poi_links(fake_pdx(),([b"REF,MAIN"],["pinned-row-1"]),([b"REF"],["different-row"]))
        self.assertEqual(o["primary_rows_bound_to_cty_ordinal"],1)
        self.assertEqual(o["original_city_label_exact_or_before_comma"],1)
        self.assertEqual(o["mixed_cty_ordinal_in_range"],1)
        self.assertEqual(o["mixed_label_match_but_different_full_record"],1)
        mixed=poi_links(fake_pdx(bucket=1,key=0),([b"REF",b"OTHER"],["row","other"]),([b"REF"],["row"]))
        self.assertEqual(mixed["primary_rows_whose_ordinal_differs_from_bucket_key"],1)
        with self.assertRaisesRegex(ValueError,"row key"):
            poi_links(fake_pdx(bucket=0,key=1),([b"REF"],["row"]),([b"REF"],["row"]))

    def test_mp0_detached_probe_only_one_field_with_no_promotion(self):
        base=bytes(300)
        p=bytearray(base[:94]); p[64:69]=b"4.4.3"
        v=detached_probes({"MP0":base},None,bytes(p),None)
        self.assertTrue(v["MP0"]["plus48_remains_empty"])
        self.assertFalse(v["MP0"]["ready_to_bind_as_resource"])
        p[48]=1
        with self.assertRaisesRegex(ValueError,"reviewed"):
            detached_probes({"MP0":base},None,bytes(p),None)
        with self.assertRaisesRegex(ValueError,"94-byte"):
            detached_probes({"MP0":base},None,base,None)

    def test_fea_probe_keeps_scale_keys_and_data(self):
        b=bytes(500)
        scale=list(range(50,63))
        upstream={"output":{"disabled_scale_keys":scale}}
        p=bytearray(b);p[0]=1;p[64:66]=b"08"
        for at,k in zip(KEY_OFFSETS,scale,strict=True):pack_into(">I",p,at,k)
        c=detached_probes({"FEA":b},upstream,None,bytes(p))
        self.assertTrue(c["FEA"]["scale_keys_match_MF003"])
        self.assertFalse(c["FEA"]["ready_to_bind_as_resource"])
        p[-1]=1
        with self.assertRaisesRegex(ValueError,"non-header"):
            detached_probes({"FEA":b},upstream,None,bytes(p))
