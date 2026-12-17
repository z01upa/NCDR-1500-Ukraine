import unittest
from optical_paths import crosscheck

# Detached records only, no optical image.
L=bytes.fromhex("01001400000001000000 02001500000001004442 030016000000020041424300")
M=bytes.fromhex("01000000001400010000 02000000001500014442 030000000016000241424300")
N={p:dict(kind="directory",lba=i) for i,p in enumerate(('/','/DB','/DB/ABC'),20)}
class Checks(unittest.TestCase):
    def test_copies(self):
        for extra in ({},{'L2':L},{'M2':M},{'L2':L,'M2':M}):
            self.assertEqual(crosscheck(dict(L=L,M=M,**extra),N)['directories'],3)
    def test_missing(self):
        with self.assertRaises(ValueError):crosscheck(dict(M=M),N)
    def test_wrong_parent_both(self):
        with self.assertRaisesRegex(ValueError,'primary tree mismatch'):
            crosscheck(dict(L=L[:26]+b'\1\0'+L[28:],M=M[:26]+b'\0\1'+M[28:]),N)
    def test_index_bit_flips(self):
        for key,base in [('L',L),('M',M),('L2',L),('M2',M)]:
            for i in range(8*len(base)):
                data=bytearray(base)
                data[i//8]^=1<<(i%8)
                with self.subTest(key=key,i=i),self.assertRaises(ValueError):
                    crosscheck({**dict(L=L,M=M),key:bytes(data)},N)
    def test_stale_tree(self):
        with self.assertRaises(ValueError):crosscheck(dict(L=L,M=M),{**N,'/DB':dict(kind='directory',lba=99)})
    def test_truncated(self):
        for i in range(len(M)):
            with self.assertRaises(ValueError):crosscheck(dict(L=L,M=M[:i]),N)
