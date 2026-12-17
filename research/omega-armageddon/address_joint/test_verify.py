from hashlib import sha256
from struct import pack, pack_into, unpack_from
from unittest import TestCase
from verify import blocks, verify
from iof.explicit import Entry, bodies
from iof.header_pair import assemble_lab
from s8.writer import transplant_same_edge_domain
from tools.ncdr231_link.NATIVE_INTERPARCEL_LINKER import container, parcel_bytes


def fixture():
    coordinates=[(10,10),(10,10),(17,17),(20,20)]
    raw=bytearray(parcel_bytes(coordinates,[],[((False,0),(False,2)),((False,1),(False,3))],
                               lab_local_coincident=True))
    position=unpack_from('<H',raw,32)[0]
    raw[position:position]=pack('<HBII',0,0,0,0x10000)
    pack_into('<H',raw,34,1)
    for i in (9,10):
        pack_into('<H',raw,4*i,unpack_from('<H',raw,4*i)[0]+11)
    mp0,_=container({'lab-0':((10,10,20,20),raw)})
    rd,typ=bytearray(274),bytearray(202)
    pack_into('<I',rd,86,3); pack_into('<I',typ,86,2)
    pack_into('<4i',rd,102,20,20,-10,-10)
    pack_into('<H',rd,159,1)
    rd[178:179]=b'A'; rd[238:239]=b'B'
    typ[161:163]=b'ST'
    io=bytes(94)+pack('<IHIHIH',94,2,0,32770,0,32768)
    il=bytes(94)+pack('<II3x',1,0)+b'A ST\0'+pack('<II3x',2,3)+b'B\0'
    return dict(MP0=mp0,RD=bytes(rd),TYP=bytes(typ),IOF=io,IL=il)


class Joined(TestCase):
    def check(self, tables, *, pins=None, rows=((0,0,0,65536),), links=((0,1,0),(0,2,3)), headers=False):
        pins=pins or {k:sha256(v).hexdigest() for k,v in tables.items()}
        return verify(tables,pins=pins,reviewed_s8=rows,reviewed_il=links,check_logical_headers=headers)
    def test_joint_structure_only(self):
        r=self.check(fixture())
        self.assertEqual((r['s8_rows'],r['explicit_owners'],r['il_rows']),(1,1,2))
        self.assertFalse(r['native_accepted'])
    def test_writers_through_joint_reader(self):
        tables=fixture()
        logical=next(blocks(tables['MP0']))
        a=unpack_from('<H',logical,32)[0]
        b=unpack_from('<H',logical,36)[0]
        empty=bytearray(logical[:a]+logical[b:])
        pack_into('<H',empty,34,0)
        for i in (9,10):
            pack_into('<H',empty,4*i,unpack_from('<H',empty,4*i)[0]-(b-a))
        rd=bytearray(tables['RD'])
        for i in (1,2):
            pack_into('<4i',rd,102+60*i,20,20,-10,-10)
        tables['RD']=bytes(rd)
        plan=[[Entry((a+1)%3,0,b'abc'),Entry((a+2)%3,3,b'abc')] for a in range(3)]
        bodies_io,bodies_il=bodies(plan,[(b'X',b''),(b'A',b'ST'),(b'B',b'')],
                                  lambda owner,key:key in (0,3))
        # The owner 0 RD stem is X; other owners refer to it during readback.
        rd[118:119]=b'X';tables['RD']=bytes(rd)
        tables['IOF'],tables['IL']=assemble_lab(tables['RD'],tables['TYP'],bodies_io,bodies_il,6,
                    lambda i,j:{(0,0):(10,10),(0,3):(20,20)}.get((i,j)))
        revision=(tables['RD'],tables['IOF'])
        rebuilt=transplant_same_edge_domain(logical,empty,3,3,source_revision=revision,target_revision=revision)
        tables['MP0']=container({'lab-0':((10,10,20,20),rebuilt)})[0]
        r=self.check(tables,links=tuple((i,x.target,x.s4) for i,v in enumerate(plan) for x in v), headers=True)
        self.assertTrue(r["logical_headers_checked"])
        self.assertEqual((r['s8_rows'],r['explicit_owners'],r['il_rows']),(1,3,6))
    def test_distinct_head_same_xy_not_substitutable(self):
        tables=fixture()
        changed=bytearray(tables['IL'])
        pack_into('<I',changed,98,1)
        tables['IL']=bytes(changed)  # Candidate rehashed, but independent review remains unchanged.
        with self.assertRaisesRegex(ValueError,'reviewed identity'):
            self.check(tables)
    def test_reviewed_s8_wrong_edge_or_word(self):
        for row in ((0,1,0,65536),(0,0,0,65537)):
            with self.subTest(row=row),self.assertRaisesRegex(ValueError,'S8 reviewed identity'):
                self.check(fixture(),rows=(row,))
    def test_previous_graph_pin_not_accepted(self):
        tables=fixture(); pins={k:sha256(v).hexdigest() for k,v in tables.items()}
        pins['MP0']='0'*64
        with self.assertRaisesRegex(ValueError,'mixed address revision'):
            self.check(tables,pins=pins)
