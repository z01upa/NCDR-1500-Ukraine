import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

import author_pack_017 as build
import pack_read_017 as read


def page(rd1=1, s8=True):
    coord=b"".join(struct.pack("<Hii",0,i*100,30) for i in range(3))
    s4=struct.pack("<BB4H",1,0,0,0,0,0)+struct.pack("<BB4H",0x12,0,0,1,0,0)+struct.pack("<BB4H",0x11,0,1,0,0,0)
    s5=b"".join(struct.pack("<HHBBHHI",0x300,0,1,1,k,k+1,364) for k in range(2))
    s7=struct.pack("<HBIHBI",0,0,0,1,0,rd1)
    addr=struct.pack("<HBIBBH",0,0,0,3,0,100) if s8 else b""
    data=(coord,b"",b"",b"",s4,s5,b"",s7,addr,b"",b"")
    sizes=(3,0,0,0,3,2,0,2,int(s8),0,0)
    at=46; h=bytearray()
    for sub,n in zip(data,sizes,strict=True):
        h+=struct.pack("<HH",at,n); at+=len(sub)
    return bytes(h)+b"\0\0"+b"".join(data)


def test_road(raw=None, *, s8=True):
    owners=[]
    for k in range(2):
        owners.append({"part":"A","edge":f"ROAD{k}","s5_key":42*4096+k,"parcel":42,"ordinal":k,"rd":k,
                       "street_id":f"S{k}","metric":364,"ends":[{"side":j,"ordinal":k+j,"foreign":False,
                           "node":f"N{k+j}","typed_xyz":[100*(k+j),30,0]} for j in (0,1)]})
    claim={"s5_key":42*4096,"side":0,"number":100,"rd":0,"position_class":4,"xy":[50,30]}
    return {"revision_sha256":"a"*64,"edition_sha256":"1"*64,"pages":{42:raw or page(s8=s8)},"owners":owners,
            "roads":[{"rd":0,"street_id":"S0","stem":"FIRST","suffix":"ROAD"},
                     {"rd":1,"street_id":"S1","stem":"SECOND","suffix":"ROAD"}],
            "addresses":[claim] if s8 else []}


def zip1(raw):
    m=zlib.compress(raw)
    return struct.pack("<4sIIIII",b"zip\1",3072,len(raw),len(m),24,24+len(m))+m


class Format(unittest.TestCase):
    def test_actual_typed_s7_and_sorted_s8(self):
        g=read.named_graph(test_road())
        k=42*4096
        self.assertEqual(g["street_names"],{0:"FIRST ROAD",1:"SECOND ROAD"})
        self.assertEqual(g["heads"][k+1]["keys"],{(k,1),(k+1,0)})
        self.assertEqual(set(g["s8"]),{(k,0,100)})

    def test_wrong_s7_ordinal_owner(self):
        with self.assertRaisesRegex(ValueError,"S5/S7"):
            read.named_graph(test_road(page(rd1=0)))

    def test_forged_s8_side(self):
        r=test_road()
        r["addresses"][0]["side"]=1
        with self.assertRaisesRegex(ValueError,"S8 proof"):
            read.named_graph(r)

    def test_unattested_s8_not_silently_moved(self):
        r=test_road()
        r["addresses"]=[]
        with self.assertRaisesRegex(ValueError,"unattested S8"):
            read.named_graph(r)

    def test_same_xy_wrong_slot_is_rejected(self):
        r=test_road()
        r["owners"][0]["ends"][1]["ordinal"]=2
        with self.assertRaisesRegex(ValueError,"physical orientation"):
            read.named_graph(r)

    def test_cross_edition_checked_with_logical_names_unchanged(self):
        r=test_road()
        g=read.named_graph(r)
        prefix=read.common_prefix(r)
        l=build.compile_names(r,g,prefix,("FIRST CITY","SECOND CITY"))
        r["edition_sha256"]="2"*64
        self.assertNotEqual(prefix,read.common_prefix(r))
        with self.assertRaisesRegex(ValueError,"foreign disabled resource edition"):
            read.unwrap("RD",l["RD"],read.common_prefix(r))

    def test_unique_road_headers_and_name_labels(self):
        r=test_road()
        g=read.named_graph(r)
        prefix=read.common_prefix(r)
        l=build.compile_names(r,g,prefix,("FIRST CITY","SECOND CITY"))
        counts={k:read.unwrap(k,b,prefix) for k,b in l.items()}
        cs,names,boxes=read.fixed_tables(l,counts,g)
        self.assertEqual(cs,("FIRST CITY","SECOND CITY"))
        self.assertEqual(names[1],"SECOND ROAD")
        self.assertEqual(boxes,{0:(0,30,100,30),1:(100,30,200,30)})

    def test_rd_missing_typed_owner_rejected(self):
        r=test_road()
        g=read.named_graph(r)
        prefix=read.common_prefix(r)
        l=build.compile_names(r,g,prefix,("FIRST CITY",))
        counts={k:read.unwrap(k,b,prefix) for k,b in l.items()}
        l["RD"]=l["RD"][:102]+bytes(4)+l["RD"][106:]
        # owner 0 already has min x == 0, target the range width instead.
        z=bytearray(l["RD"])
        struct.pack_into("<i",z,110,99)
        l["RD"]=bytes(z)
        with self.assertRaisesRegex(ValueError,"not bound"):
            read.fixed_tables(l,counts,g)

    def test_explicit_empty_not_converted_into_implicit(self):
        r=test_road()
        g=read.named_graph(r)
        with self.assertRaisesRegex(ValueError,"implicit or sparse"):
            build.compile_corners(g,read.common_prefix(r),[[0,1,"N1"],[1,0,"N1"]])

    def test_visible_label_and_edit_attestation_are_exact(self):
        raw,p=build.fixture()
        self.assertEqual(read.sha(raw),read.INTENT_SHA)
        self.assertEqual(len(p["sites"]),8)
        self.assertEqual(sum(x[8] is not None for x in p["sites"]),4)
        self.assertEqual(len(p["corners"]),8)

    def test_bounded_zip_transport_and_wrong_tail(self):
        raw=b"A"*152
        x=zip1(raw)
        self.assertEqual(read.zip_read(x)[0],raw)
        with self.assertRaisesRegex(ValueError,"page cursor"):
            read.zip_read(x+b"\0")

    def test_wrong_extent_backed_archive_does_not_read_genuine_payload(self):
        x=bytearray(zip1(b"A"*152))
        struct.pack_into("<I",x,8,151)
        with self.assertRaisesRegex(ValueError,"decompressed"):
            read.zip_read(bytes(x))

    def test_argument_receipt_and_output_fencing(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            with self.assertRaisesRegex(ValueError,"fresh"):
                build.save(root/"installable.iso",{"SOME":b"x"},b"{}")
            target=root/"map.NON_DRIVABLE"
            build.save(target,{"SOME":b"x"},b"{}")
            self.assertEqual((target/"SOME").read_bytes(),b"x")
            with self.assertRaisesRegex(ValueError,"fresh"):
                build.save(target,{"SOME":b"z"},b"{}")
            self.assertEqual((target/"SOME").read_bytes(),b"x")

    def test_reject_duplicate_keys_in_external_json(self):
        with self.assertRaisesRegex(ValueError,"duplicate"):
            read.parse(b'{"x":1,"x":2}')


if __name__=="__main__":
    unittest.main()
