import io
from copy import deepcopy
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
import zlib

import atlas_scene_017 as compiler
import compose_017 as pixels
import scene_read_017 as r


class Cell(SimpleNamespace):
    def __init__(self, plain, record_count):
        super().__init__(plain=plain,record_count=record_count)


def emit(cells,start):
    z=b"".join(c.plain for c in cells)
    dd=bytearray()
    x=start
    for c in cells:
        dd+=struct.pack(">IIH",x,len(c.plain),c.record_count)
        x+=len(c.plain)
    return bytes(dd)+struct.pack(">I",x), z


def fixtures():
    g=SimpleNamespace(x=0,y=0,X=63,Y=63,dx=64,dy=64,nx=1,ny=1)
    atom=lambda l,s:compiler.Atom("ROAD",None if s else 0,l,0,(10,10),(20,20),s,0,"ROAD_N", (0x1000,))
    a={(l,0):[atom(l,b"")] for l in (1,2,3)}
    a[3,0].append(atom(3,b"D MAIN ROAD"))
    refs=[o.provenance(j) for k in sorted(a) for j,o in enumerate(a[k])]
    return compiler.serialize(g,a,SimpleNamespace(Cell=Cell,emit_cells=emit)),refs


def ownership():
    return [dict(edge="ROAD",s5_key=0x1000,rd=0,street_id="ROAD_N",
                 ends=[dict(side=0,typed_xyz=[10,10,0]),dict(side=1,typed_xyz=[20,20,1])])]


class AtlasFee(unittest.TestCase):
    def test_disabled_streets_labels(self):
        f,_=fixtures()
        rows,grid=r.read_fea(f)
        self.assertEqual(grid,[0,0,64,64,1,1])
        self.assertEqual([x.kind for x in rows],[190,190,190,195])
        self.assertEqual((rows[-1].a,rows[-1].b),((10,10),(20,20)))

    def test_enabled_or_tail_refuse(self):
        f,_=fixtures()
        with self.assertRaisesRegex(ValueError,"disabled"):
            r.read_fea(b"X"+f[1:])
        with self.assertRaisesRegex(ValueError,"tail"):
            r.read_fea(f+b"X")

    def test_wrong_nominal_key_refuse(self):
        f,_=fixtures()
        f=bytearray(f)
        struct.pack_into(">I",f,100+76*3+48,300000)
        with self.assertRaisesRegex(ValueError,"keys"):
            r.read_fea(bytes(f))

    def test_exact_compressed_span(self):
        p=b"r"*300
        z=zlib.compress(p)
        self.assertEqual(r.inflate(z,300),p)
        with self.assertRaises(ValueError):
            r.inflate(z+b"\0",300)

    def test_provenance_and_wrong_s5(self):
        f,refs=fixtures()
        rows,_=r.read_fea(f)
        self.assertEqual(r.verify_lineage(rows,refs,ownership(),{0:"D MAIN ROAD"}),(3,1))
        refs[0]["physical_s5_keys"]=[0x1001]
        with self.assertRaisesRegex(ValueError,"ownership"):
            r.verify_lineage(rows,refs,ownership(),{0:"D MAIN ROAD"})

    def test_wrong_label_from_other_rd(self):
        f,refs=fixtures()
        rows,_=r.read_fea(f)
        with self.assertRaisesRegex(ValueError,"label"):
            r.verify_lineage(rows,refs,ownership(),{0:"OTHER WAY"})

    def test_identical_xy_but_unequal_typed_end_refused_as_reciprocal(self):
        a=ownership()
        q=deepcopy(a[0]);q["s5_key"]=0x2001;q["ends"][1]["typed_xyz"][2]=2
        with self.assertRaisesRegex(ValueError,"reciprocal"):
            r.edge_refs([*a,q])

    def test_nominal_scale_and_view_real_png(self):
        f,_=fixtures()
        rows,_=r.read_fea(f)
        a,p=pixels.compose(rows,scale=200000,turn=0,center=(15,15),extent=64)
        b,q=pixels.compose(rows,scale=100000,turn=0,center=(15,15),extent=64)
        c,h=pixels.compose(rows,scale=200000,turn=1,center=(17,15),extent=64)
        self.assertTrue(a.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(p["road_pixels"],q["road_pixels"])
        self.assertGreater(p["text_pixels"],0)
        self.assertEqual(q["text_pixels"],0)
        self.assertNotEqual(p["labels"][0]["pixel_anchor"],h["labels"][0]["pixel_anchor"])
        self.assertEqual(len({r.sha(a),r.sha(b),r.sha(c)}),3)

    def test_clipped_not_unbounded(self):
        self.assertEqual(len(list(pixels.line((-100_000,10),(100_000,10)))),pixels.W)
        self.assertEqual(list(pixels.line((-10,-10),(-2,-4))),[])

    def test_exact_name_unsupported_reject(self):
        with self.assertRaises(ValueError):
            r.exact_name({4:b""},4)
        with self.assertRaises(ValueError):
            r.exact_name({1:"A/B"},1)

    def test_live_proof_and_directory_fail_closed(self):
        with TemporaryDirectory() as t:
            p=Path(t)/"scene.NON_DRIVABLE"
            f,_=fixtures()
            compiler.save(p,{"scope":"inert unit scene"},{r.FEA_NAME:f})
            self.assertEqual(r.plain(p/r.FEA_NAME),f)
            with self.assertRaises(ValueError):
                compiler.save(p,{}, {})
            q=p/"link"
            q.symlink_to(p/r.FEA_NAME)
            with self.assertRaises(OSError):
                r.plain(q)

    def test_short_reviewed_policy_has_no_ambiguous_default(self):
        self.assertEqual(r.display_name({0:"MAIN ROAD"},0,"reviewed-first-word"),b"MAIN")
        with self.assertRaisesRegex(ValueError,"ambiguous"):
            r.display_name({0:"MAIN ROAD",1:"MAIN AVENUE"},0,"reviewed-first-word")
        with self.assertRaises(ValueError):
            r.display_name({1:"TOOLONGLY STREET"},1,"reviewed-first-word")

    def test_wrong_edition_boundary(self):
        with self.assertRaisesRegex(ValueError,"edition"):
            r.revision_ids({"revision_sha256":"1"*64,"edition_sha256":"2"*64},
                           {"edition_sha256":"3"*64})


if __name__=="__main__":
    unittest.main()
