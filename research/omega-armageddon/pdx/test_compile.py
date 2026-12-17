import unittest
from unittest.mock import patch
from pdx_buckets import encode
from compiler import Point,compile_lab
from audit import verify
import zlib,struct
from hashlib import sha256

def source(n):
    rows=[Point(('Library %d'%i).encode(),b'',0,i//10,b'LAB',b'',i%100,i//100,0,0,0) for i in range(n)]
    return (0,0,100,1000),(10,25),rows,[10]*(n//10),list(range(0,n,2))
class Tests(unittest.TestCase):
    def test_roundtrip(self):
        args=source(200)
        raw=compile_lab(*args);verify(raw,*args)
        self.assertEqual(raw,compile_lab(*args))
        for i in [0,8,12,16,100,-1]:
            err=bytearray(raw);err[i]^=1
            with self.assertRaises((ValueError,zlib.error,struct.error)):verify(err,*args)
        with self.assertRaises(ValueError):verify(raw,*args[:-1],list(range(1,200,2)))
    def test_rejects_overlapping_city_key_intervals(self):
        bounds,step,rows,part,sel=source(20)
        rows[0]=rows[0]._replace(city_key=1)
        args=(bounds,step,rows,part,sel)
        # Fault injection: a writer disregards overlapping bucket key intervals,
        # but keeps every source record, directory minimum, offset and checksum.
        bodies=[b''.join(map(encode,rows[i:i+10])) for i in (0,10)]
        directory=struct.pack('>6I',0,10,0,1,10,len(bodies[0]))
        with patch('compiler.build', return_value=(directory,b''.join(bodies),[])):
            malformed=compile_lab(*args)
        with self.assertRaises(ValueError):
            verify(malformed,*args)
    def test_reject(self):
        bounds,step,rows,part,sel=source(20)
        for which in [dict(name=b'A'*36),dict(x=100),dict(city_key=True),dict(phone=b'\0')]:
            with self.assertRaises(ValueError):compile_lab(bounds,step,[rows[0]._replace(**which)]+rows[1:],part,sel)
        for bad in [[],[0,0],[20],[-1]]:
            with self.assertRaises(ValueError):compile_lab(bounds,step,rows,part,bad)
    def test_fault_injected_secondary_selectors(self):
        bounds,step,rows,counts,_=source(20)
        for supplied, actual in [([0,0],[0,0]),([-1],[19]),([False],[0])]:
            items=[rows[i] for i in actual]
            cell=items[0].x//step[0]*40+items[0].y//step[1]
            forged=(struct.pack('>III',cell,len(items),0),b''.join(map(encode,items)),[])
            with self.subTest(selection=supplied):
                with patch('compiler.spatial',return_value=forged):
                    raw=compile_lab(bounds,step,rows,counts,supplied)
                with self.assertRaisesRegex(ValueError,'POI readback mismatch'):
                    verify(raw,bounds,step,rows,counts,supplied)
if __name__=='__main__':
    args=source(20000)
    raw=compile_lab(*args); verify(raw,*args)
    if raw!=compile_lab(*args):raise ValueError('unstable')
    print(len(raw),sha256(raw).hexdigest())
    import sys
    if len(sys.argv)>1:
        if len(sys.argv)!=2 or not sys.argv[1].endswith('.NON_DRIVABLE.pdxlab'):
            raise SystemExit('expected OUTPUT.NON_DRIVABLE.pdxlab')
        with open(sys.argv[1],'xb') as out:out.write(raw)
