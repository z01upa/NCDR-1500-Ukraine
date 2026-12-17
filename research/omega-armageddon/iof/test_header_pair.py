from struct import pack_into
import unittest
from test_audit import fixture
from header_pair import assemble_lab, verify_pair


class Headers(unittest.TestCase):
    def test_assembled_pair(self):
        rd,typ,io,il,pos = fixture()
        rd[48:52] = b'TEST'
        wrapped=assemble_lab(rd,typ,io[94:],il[94:],2,pos)
        self.assertEqual(verify_pair(rd,typ,*wrapped,pos),(3,1,2))

    def test_header_mutations(self):
        rd,typ,io,il,pos = fixture()
        wrapped=assemble_lab(rd,typ,io[94:],il[94:],2,pos)
        for f,off in ((0,48),(1,48),(0,84),(1,84),(0,86),(0,90),(1,90)):
            bad=list(wrapped);bad[f]=bytearray(bad[f]);bad[f][off]^=1
            with self.subTest(file=f,offset=off),self.assertRaises(ValueError):
                verify_pair(rd,typ,*bad,pos)
        wrong_count=bytearray(wrapped[1])
        pack_into('<I',wrong_count,86,1)
        with self.assertRaisesRegex(ValueError,'decoded IL record count'):
            verify_pair(rd,typ,wrapped[0],wrong_count,pos)
