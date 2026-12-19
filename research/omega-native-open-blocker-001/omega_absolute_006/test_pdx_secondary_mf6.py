
import json
import os
from pathlib import Path
from struct import pack,pack_into,unpack_from
import tempfile
import unittest
import zlib

from pdx_bound_dual_mf6 import compile_dual,build,digest
from pdx_secondary_mf6 import Grid, compile_secondary, parse_row, load_rows
from pdx_native_region_mf6 import oracle, s32

REPO=Path(os.environ.get('MF006_TEST_REPO') or Path(__file__).resolve().parents[3])


def wire(name,ci,x,y):
    return (name+b'\0\0'+pack('>2I',0,ci)+(b'LAB ALPHA' if ci==0 else b'LAB BETA')+
            b'\0\0'+pack('>iiIII',x,y,23,2,1))


def fixtures():
    logical=bytearray(94+178*2)
    pack_into('<HII',logical,84,3,2,len(logical))
    names=(b'LAB ALPHA',b'LAB BETA')
    rsha=[]
    for i,city in enumerate(names):
        p=94+178*i
        pack_into('<I',logical,p,i)
        logical[p+34:p+34+len(city)]=city
        rsha.append(digest(logical[p:p+178]))
    z=zlib.compress(logical,9)
    cty=pack('<4sIIIII',b'zip\1',3072,len(logical),len(z),24,24+len(z))+z
    records=[wire(b'LAB SHARED',0,5,4),wire(b'LAB SPLIT',0,5,4),wire(b'LAB SHARED',1,5,4),
             wire(b'LAB EAST',1,12,10)]
    manifest=json.dumps([[i,rsha[i],r.hex()] for i,r in zip((0,0,1,1),records,strict=True)]).encode()
    design={'grid':[-10,-6,20,15,10,7],'mode':2,'selection':[1,2,3]}
    mp=bytes(114)
    hashes={'mp0_sha256':digest(mp),'physical_cty_sha256':digest(cty),
            'logical_cty_sha256':digest(logical),'input_rows_sha256':digest(manifest)}
    return mp,cty,manifest,design,hashes,records


def run(transform=lambda p:None, **changes):
    mp,cty,manifest,d,h,records=fixtures()
    transform(d)
    plan=json.dumps(d).encode()
    return compile_dual(REPO,mp,cty,manifest,plan,h|{'design_sha256':digest(plan)}|changes)


class Secondary(unittest.TestCase):
    def test_grid_ceil_half_open(self):
        g=Grid(-10,-6,20,15,10,7)
        self.assertEqual((g.nx,g.ny),(3,3))
        self.assertEqual({g.key(-10,-6),g.key(-1,0),g.key(0,1),g.key(19,14)},{0,4,8})
        for pt in ((20,14),(19,15),(-11,1),(1,-7)):
            with self.assertRaisesRegex(ValueError,'half-open'):
                g.key(*pt)

    def test_grid_bounds_and_bool(self):
        for args in ((0,0,10,10,0,5),(0,0,1<<30,1<<30,1,1),
                     (False,0,10,10,1,1),(0,3,2,3,1,1)):
            with self.assertRaises(ValueError):
                Grid(*args)

    def test_native_independent_oracle_and_signed_key(self):
        g=Grid(0,0,30,30,10,10)
        table=[(12,7,11,-1)]*9
        self.assertEqual(oracle(g,17,13,table),(4,6,[(1,1),(0,1),(1,0)]))
        self.assertEqual(s32(2**32-1),-1)

    def test_independent_structure_readback(self):
        sections,r=run()
        mg,ct,m,ds,pins,raw=fixtures()
        self.assertEqual(r['primary_count'],4)
        self.assertEqual(r['secondary_count'],3)
        self.assertFalse(r['full_pdx'])
        si,sp=sections['SECONDARY-INDEX.bin'],sections['SECONDARY-ROWS.bin']
        a=unpack_from('>3I',si,0); b=unpack_from('>3I',si,12)
        self.assertEqual((a,b),((4,2,0),(8,1,len(raw[1])+len(raw[2]))))
        self.assertEqual(sp,raw[1]+raw[2]+raw[3])
        src=[r.city for r in load_rows(sp,0,b[2],2)]
        self.assertEqual(src,[0,1])
        self.assertEqual(unpack_from('>3I',sections['PRIMARY-INDEX.bin']), (0,4,0))

    def test_membership_refuses_missing_primary_poi(self):
        with self.assertRaisesRegex(ValueError,'omits'):
            run(lambda d:d.update(selection=[2,3]))

    def test_membership_refuses_both_alternate_cities(self):
        with self.assertRaisesRegex(ValueError,'one city'):
            run(lambda d:d.update(selection=[0,1,2,3]))

    def test_duplicate_and_invalid_selector(self):
        for rows in ([1,2,2,3],[1,True,3],[1,2,9]):
            with self.assertRaisesRegex(ValueError,'selector'):
                run(lambda d:d.update(selection=rows))

    def test_selection_preserves_explicit_nonlexical_order(self):
        a,_=run()
        b,_=run(lambda d:d.update(selection=[2,1,3]))
        self.assertNotEqual(a['SECONDARY-ROWS.bin'],b['SECONDARY-ROWS.bin'])
        for k in ('PRIMARY-ROWS.bin','PRIMARY-INDEX.bin','SECONDARY-INDEX.bin'):
            self.assertEqual(a[k],b[k])

    def test_pins_and_mode2(self):
        for k in ('mp0_sha256','physical_cty_sha256','logical_cty_sha256','input_rows_sha256','design_sha256'):
            with self.assertRaises(ValueError):
                run(**{k:'0'*64})
        with self.assertRaisesRegex(ValueError,'modes'):
            run(lambda d:d.update(mode=3))

    def test_stable_global_offsets_and_trailing_bytes(self):
        g=Grid(0,0,50,40,10,10); a=wire(b'LAB Z',0,20,5); b=wire(b'LAB A',0,21,5)
        si,sb=compile_secondary(g,[a,b],start_offset=35)
        self.assertEqual(unpack_from('>3I',si),(8,2,35))
        self.assertEqual(sb,a+b)
        with self.assertRaisesRegex(ValueError,'trailing'):
            compile_secondary(g,[a+b'X'])
        with self.assertRaisesRegex(ValueError,'limit'):
            compile_secondary(g,[a],start_offset=2**32-5)

    def test_two_clean_builds(self):
        mp,cty,manifest,d,h,raw=fixtures(); plan=json.dumps(d).encode()
        h['design_sha256']=digest(plan)
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory); args=[p/i for i in ('mp','ct','r','d','b')]
            for k,v in zip(args,(mp,cty,manifest,plan,json.dumps(h).encode()),strict=True):
                k.write_bytes(v)
            dest=[p/f'{j}.NON_DRIVABLE.pdx-dual' for j in ('a','b')]
            a=build(REPO,*args,dest[0]);b=build(REPO,*args,dest[1])
            self.assertEqual(a,b)
            self.assertEqual({k.name:k.read_bytes() for k in dest[0].iterdir()},
                             {k.name:k.read_bytes() for k in dest[1].iterdir()})
            with self.assertRaisesRegex(ValueError,'existing|exists'):
                build(REPO,*args,dest[0])
            with self.assertRaisesRegex(ValueError,'detached'):
                build(REPO,*args,p/'REAL.PDX')

if __name__=='__main__':
    unittest.main()

