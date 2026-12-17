import unittest
from delft import delft


def pair(rows):
    return [(2,rows),(2,rows.copy())]


class Test(unittest.TestCase):
    def test_axes(self):
        f=pair([(0,'BAGIJN HOF'),(1,'BAGIJN HOF')])
        r=pair([(0,'X'),(1,'Y')])
        self.assertEqual(delft(f,r),('LABEL_PRESENT','LABEL_NOT_VISIBLE'))
        self.assertEqual(delft(f,pair([(0,'OUDE DELFT')])),
                         ('LABEL_PRESENT','UNKNOWN'))
    def test_overlaps(self):
        f=pair([(0,'X'),(1,'Y'),(1,'Y')])
        self.assertEqual(delft(f,f)[0],'LABEL_NOT_VISIBLE')
        f[1][1].append((1,'Z'))
        with self.assertRaises(ValueError): delft(f,f)
    def test_reopen(self):
        r=pair([(0,'X'),(1,'Y')])
        r[1][1][0]=(0,'OUDE DELFT')
        self.assertEqual(delft(r,r),('UNSTABLE','UNSTABLE'))
