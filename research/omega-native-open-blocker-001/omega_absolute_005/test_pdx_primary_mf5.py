from collections import Counter
import json
from pathlib import Path
from struct import pack,pack_into
import tempfile
import unittest
import zlib

from pdx_primary_mf5 import (Bucket,Binding,CityRow,IDX,TARGET,compile_primary,
                             compile_bound_primary,cty_table,hx,inflate_author_cty,
                             rows,threshold_interval,StockCategory)
from pdx_bound_primary_mf5 import build, read_binding


def row(c,name=b'LAB CITY'):
    return b'LAB POINT\0\0'+pack('>2I',0,c)+name+b'\0\0'+bytes(20)


def feed(runs):
    return [CityRow(row(k),k) for k,n in runs for _ in range(n)]


def logical(ctys):
    out=bytearray(94+178*len(ctys))
    pack_into('<HII',out,84,3,len(ctys),len(out))
    for i,x in enumerate(ctys):
        p=94+178*i
        pack_into('<I',out,p,i)
        out[p+34:p+34+len(x)]=x
    return bytes(out)


def zip1_single(data):
    comp=zlib.compress(data,9)
    return pack('<4sIIIII',b'zip\1',3072,len(data),len(comp),24,24+len(comp))+comp


class Planner(unittest.TestCase):
    def test_cut_exactly_on_full_city(self):
        wire=feed([(2,66),(4,1),(6,1)])
        idx,data,b=compile_primary(2,wire,start_offset=300)
        self.assertEqual((b[0].first,b[0].last,b[0].rows,b[0].before_last_city),(2,4,67,66))
        self.assertEqual((b[1].first,b[1].rows),(6,1))
        self.assertEqual(data,b''.join(x.wire for x in wire))
        self.assertEqual(tuple(IDX.iter_unpack(idx)),((2,67,300),(6,1,300+sum(len(x.wire) for x in wire[:-1]))))

    def test_not_a_maximum_or_split(self):
        _,_,b=compile_primary(2,feed([(0,66),(12,107),(40,1)]))
        self.assertEqual([x.rows for x in b],[173,1])

    def test_mode1_distinct_cities(self):
        _,_,b=compile_primary(1,feed([(0,66),(12,107),(40,1)]))
        self.assertEqual([(x.first,x.rows) for x in b],[(0,66),(12,107),(40,1)])

    def test_threshold_calibration_not_hard_cap(self):
        _,_,bs=compile_primary(2,feed([(1,66),(2,1),(8,10),(9,90)]))
        runs=(((1,66),(2,1)),((8,10),(9,90)))
        cat=StockCategory(4,2,167,{},tuple((x.first,x.rows,x.offset) for x in bs),runs,(),(0,0),(0,0))
        self.assertEqual(threshold_interval([cat]),((67,67),1))

    def test_nonascending_and_split(self):
        for a in (((2,1),(1,1)),((0,1),(3,1),(0,1))):
            with self.assertRaisesRegex(ValueError,'ascending'):
                compile_primary(2,feed(a))

    def test_foreign_type_and_offset(self):
        with self.assertRaisesRegex(ValueError,'modes'):
            compile_primary(3,feed([(0,1)]))
        with self.assertRaisesRegex(ValueError,'overflow'):
            compile_primary(1,feed([(0,1)]),start_offset=2**32-10)
        with self.assertRaisesRegex(ValueError,'empty'):
            compile_primary(2,[])

    def test_exact_record_size(self):
        raw=row(2)
        tuple(rows(raw,0,len(raw),1))
        with self.assertRaises(ValueError):tuple(rows(raw,0,len(raw)-1,1))
        with self.assertRaises(ValueError):tuple(rows(raw+b'a',0,len(raw)+1,1))

    def setup_binding(self):
        src=logical([b'FIRST',b'SECOND'])
        p=zip1_single(src)
        g=bytes(114)
        _,second=cty_table(src)
        proof=json.dumps([[1,second[1],row(1,b'SECOND').hex()]],separators=(',',':')).encode()
        return g,p,src,proof,Binding(hx(g),hx(p),hx(src),hx(proof))

    def test_authored_projection_positive(self):
        g,p,src,proof,b=self.setup_binding()
        ix,a,r=compile_bound_primary(2,g,p,src,proof,b)
        self.assertEqual(tuple(IDX.iter_unpack(ix)),((1,1,0),))
        self.assertEqual(a,row(1,b'SECOND'))
        self.assertEqual(r['release'],'NO_GO')
        self.assertFalse(r['full_pdx'])

    def test_wrong_readback_fails_with_updated_sha(self):
        g,p,src,proof,b=self.setup_binding()
        forged=logical([b'SECOND',b'FIRST'])
        b=Binding(b.mp0_sha256,b.physical_cty_sha256,hx(forged),b.input_rows_sha256)
        with self.assertRaisesRegex(ValueError,'not the same physical'):
            compile_bound_primary(2,g,p,forged,proof,b)

    def test_foreign_in_range_cty_rejected(self):
        g,p,src,proof,b=self.setup_binding()
        forged=logical([b'SECOND',b'FIRST'])
        p2=zip1_single(forged)
        b2=Binding(hx(g),hx(p2),hx(forged),hx(proof))
        with self.assertRaisesRegex(ValueError,'does not own'):
            compile_bound_primary(2,g,p2,forged,proof,b2)

    def test_wrong_row_label_and_owner(self):
        g,p,src,proof,b=self.setup_binding()
        for wire in (row(1,b'FIRST'),row(0,b'SECOND')):
            forged=json.loads(proof)
            forged[0][2]=wire.hex()
            raw=json.dumps(forged).encode()
            with self.assertRaisesRegex(ValueError,'wire row city'):
                compile_bound_primary(2,g,p,src,raw,Binding(hx(g),hx(p),hx(src),hx(raw)))

    def test_wrong_graph_or_changed_rows_stops_before_build(self):
        g,p,src,proof,b=self.setup_binding()
        with self.assertRaisesRegex(ValueError,'mixed MP0'):
            compile_bound_primary(2,g+b't',p,src,proof,b)
        with self.assertRaisesRegex(ValueError,'unpinned row'):
            compile_bound_primary(2,g,p,src,proof+b' ',b)

    def test_zip1_extent_and_max(self):
        _,p,src,_,_=self.setup_binding()
        self.assertEqual(inflate_author_cty(p),src)
        mut=bytearray(p);mut[12]^=1
        with self.assertRaisesRegex(ValueError,'maximum'):
            inflate_author_cty(mut)
        with self.assertRaisesRegex(ValueError,'extent'):
            inflate_author_cty(p+b'a')

    def test_two_clean_detached_builds_and_no_rewrite(self):
        g,p,src,proof,b=self.setup_binding()
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)
            w=[d/x for x in ('MP0.in','CTY.in','Rows.json','Binding.json')]
            for path,data in zip(w,(g,p,proof,json.dumps(b.__dict__).encode()),strict=True):
                path.write_bytes(data)
            A=d/'A.NON_DRIVABLE.pdx-primary'; B=d/'B.NON_DRIVABLE.pdx-primary'
            self.assertEqual(build(2,*w,A),build(2,*w,B))
            self.assertEqual({x.name:x.read_bytes() for x in A.iterdir()},
                             {x.name:x.read_bytes() for x in B.iterdir()})
            with self.assertRaisesRegex(ValueError,'already exists'):
                build(2,*w,A)
            with self.assertRaisesRegex(ValueError,'detached'):
                build(2,*w,d/'DB')
            self.assertEqual([x.read_bytes() for x in w[:3]],[g,p,proof])

    def test_duplicate_pin_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'bind.json';p.write_text('{"cty":1,"cty":2}')
            with self.assertRaisesRegex(ValueError,'duplicate'):
                read_binding(p)


if __name__=='__main__':
    unittest.main()
