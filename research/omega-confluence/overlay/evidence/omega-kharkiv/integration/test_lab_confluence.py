import struct
import unittest
import zlib
from decimal import Decimal
from lab_confluence import render
from ncdr_mac.native_container import parts, inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read
from tools.ncdr231_link.NATIVE_INTERPARCEL_LINKER import parcel_bytes

def wire(xy, pairs):
    return parcel_bytes(xy, [], [tuple((False,j) for j in e) for e in pairs],
                        lab_local_coincident=True)

def mp0(rows):
    h=bytearray(114)
    h[:13]=b'(*$SIEMENS&^)'
    struct.pack_into('<I',h,86,len(rows))
    struct.pack_into('<H',h,112,len(rows))
    struct.pack_into('<4i',h,94,*tuple(fun(row[j] for row,_ in rows)
          for j,fun in enumerate((min,min,max,max))))
    table=bytearray()
    tail=bytearray()
    for box,raw in rows:
        z=zlib.compress(raw)
        table+=struct.pack('<4iIHH',*box,114+28*len(rows)+len(tail),len(raw),len(z))
        tail+=z
    return bytes(h+table+bytes(4*len(rows))+tail)

class ConfluenceTest(unittest.TestCase):
    def setUp(self):
        self.xy=[(0,0),(1,0),(2,0)]
        self.old=wire(self.xy,[(0,1),(1,2)])
        self.base=mp0([((0,0,2,0),self.old),
                       ((10,0,11,0),wire([(10,0),(11,0)],[(0,1)]))])
    def invoke(self,xy,pairs, additions=True, altered_metadata=False):
        def recover(src,geo,receipt,*,accepted_payload):
            raw=bytearray(wire(xy,pairs))
            if altered_metadata:
                raw[read(raw)["index"][5][0]+4]=0
            accepted_payload(0,read(self.old),bytes(raw),[((50,1),(9,7))],
                 [4,6,7],[4,6,9,7],{9:(Decimal('0.00001'),Decimal(0)),
                                    7:(Decimal('0.00002'),Decimal(0))})
            return {'edges_represented_in_checked_local_payloads': int(additions)}
        return render(self.base,self.base,b'',{},recover,lambda a,b:5)
    def test_round_trip(self):
        result, proof=self.invoke([(0,0),(1,0),(1,0),(2,0)],[(0,1),(1,3),(2,3)])
        _,rows,_,streams=parts(result)
        self.assertEqual(parts(self.base)[3][1],streams[1])
        g=read(inflate(streams[0],rows[0][5]))
        self.assertEqual(g['nodes'][1]['refs'],[0,1])
        self.assertEqual(g['nodes'][2]['refs'],[2])
        self.assertEqual([r['length_word'] for r in g['edges']],[1,1,16])
        self.assertEqual(proof['physical_S5'],4)
    def test_old_incidence_redirect_rejected(self):
        with self.assertRaisesRegex(ValueError,'endpoint identities'):
            self.invoke([(0,0),(1,0),(1,0),(2,0)],[(0,2),(1,3),(2,3)])
    def test_restored_incidence_redirect_rejected(self):
        with self.assertRaisesRegex(ValueError,'restored endpoint'):
            self.invoke([(0,0),(1,0),(1,0),(2,0)],[(0,1),(1,3),(2,0)])
    def test_changed_catalog_boundary_rejected(self):
        with self.assertRaisesRegex(ValueError,'parcel bounds'):
            self.invoke([(0,0),(1,0),(1,0),(3,0)],[(0,1),(1,3),(2,3)])
    def test_invalid_accounting_rejected(self):
        with self.assertRaisesRegex(ValueError,'source incidence'):
            self.invoke([(0,0),(1,0),(1,0),(2,0)],[(0,1),(1,3),(2,3)],False)
    def test_changed_existing_s5_opaque_rejected(self):
        with self.assertRaisesRegex(ValueError,'flags or metadata'):
            self.invoke([(0,0),(1,0),(1,0),(2,0)],[(0,1),(1,3),(2,3)],altered_metadata=True)
