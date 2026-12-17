import unittest
from joliet import ident,path_index

def row(name, sector, parent, endian):
    return bytes([len(name),0])+sector.to_bytes(4,endian)+parent.to_bytes(2,endian)+name+b"\0"*(len(name)%2)

class JolietIndexTest(unittest.TestCase):
    def test_both_orders(self):
        rows=[]
        for endian in ('little','big'):
            rows.append(path_index(row(b'\0',21,1,endian)+row('DB'.encode('utf-16-be'),25,1,endian),endian))
        self.assertEqual(rows[0],rows[1])
    def test_reject_missing_parent(self):
        with self.assertRaisesRegex(ValueError,'parent'):
            path_index(row(b'\0',21,1,'little')+row(b'\x00A',23,2,'little'),'little')
    def test_reject_ambiguous_name(self):
        with self.assertRaises(ValueError):
            ident('../x'.encode('utf-16-be'))
    def test_reject_bad_padding(self):
        bad=row(b'\0',21,1,'little')[:-1]+b'\1'
        with self.assertRaisesRegex(ValueError,'bad path row'):
            path_index(bad,'little')

if __name__=='__main__':
    unittest.main()
