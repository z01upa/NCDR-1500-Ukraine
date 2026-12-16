import struct as s
import unittest
from collections import Counter
from join import lists,endpoints

def fixtures():
    header=b'\0'*94
    return (header+s.pack('<IHIHIH',94,2,0,32768,0,32768),
            header+s.pack('<II4xII4x',1,4096,2,8192))

def parcel():
    d=bytearray(91)
    s.pack_into('<HHHHHH',d,16,46,2,66,1,80,0)
    s.pack_into('<HHH',d,32,80,1,91)
    d[46]=d[56]=1
    s.pack_into('<HH',d,72,0,1)
    s.pack_into('<HBII',d,80,0,0,1,5)
    return d

class JoinTest(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(list(lists(*fixtures(),3)),[(0,1,4096),(0,2,8192)])
        self.assertEqual(endpoints(parcel(),2,Counter())[1],{0:{1},1:{1}})
    def test_offsets_and_targets(self):
        iof,il=map(bytearray,fixtures())
        for buf,offset,width,value in [(iof,94,'I',95),(il,94,'I',0),(il,106,'I',1),(il,106,'I',3)]:
            old=s.unpack_from('<'+width,buf,offset)[0]
            s.pack_into('<'+width,buf,offset,value)
            with self.assertRaises(ValueError): list(lists(iof,il,3))
            s.pack_into('<'+width,buf,offset,old)
        with self.assertRaises(ValueError): list(lists(iof,il+b'\0',3))
    def test_endpoints_and_id_domain(self):
        d=parcel()
        for offset,width,value in [(34,'H',2),(80,'H',1),(83,'I',2),(74,'H',2)]:
            bad=d[:]
            s.pack_into('<'+width,bad,offset,value)
            with self.assertRaises(ValueError): endpoints(bad,2,Counter())

if __name__=='__main__':unittest.main()
