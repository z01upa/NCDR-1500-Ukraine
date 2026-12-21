"""Focused regressions: content and edition binding, not release acceptance."""
import json,sqlite3,tempfile,unittest
from fractions import Fraction
from pathlib import Path
from read_strokes import axis,verify
from road_strokes import build,sha,snap
class Strokes(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);d=Path(self.tmp.name)
        self.src=d/'s.sqlite';self.out=d/'private';self.o2=d/'private2'
        with sqlite3.connect(self.src) as c:
            c.executescript('CREATE TABLE meta(k,v);CREATE TABLE points(id INTEGER PRIMARY KEY,x INTEGER,y INTEGER);CREATE TABLE segments(key TEXT PRIMARY KEY,way_id INTEGER,a INTEGER,b INTEGER,ax INTEGER,ay INTEGER,bx INTEGER,by INTEGER);')
            c.executemany('INSERT INTO meta VALUES(?,?)',{'schema':'omega025-neutral/v1','profile':'fixture','disposition':'LAB_NON_DRIVABLE_NOT_MP0','source_sha256':'0'*64}.items())
            pts={1:(0,0),2:(1000,1000),3:(1010,1010),4:(4_000_000,1000),5:(0,0)}
            c.executemany('INSERT INTO points VALUES(?,?,?)',[(i,*p) for i,p in pts.items()])
            c.executemany('INSERT INTO segments VALUES(?,?,?,?,?,?,?,?)',[(k,1,a,b,*pts[a],*pts[b]) for k,a,b in [('a',1,2),('b',5,2),('c',2,3),('d',3,4)]])
        self.pin=sha(self.src)
    def compile(self,o=None):return build(self.src,o or self.out,1,self.pin)
    def check(self):return verify(self.src,self.out,1,self.pin)
    def mutate(self,name,transform):
        q=self.out/name;q.write_bytes(transform(q.read_bytes()))
        p=self.out/'manifest.json';m=json.loads(p.read_bytes());m['files'][name]=sha(q);p.write_text(json.dumps(m))
    def test_held_and_twins(self):
        self.compile();self.compile(self.o2);v=self.check()
        self.assertEqual((v['records'],v['occupied'],v['holds']),(2,1,{'COLLAPSED_E5':1,'DELTA_OUTSIDE_I16':1}))
        for p in self.out.iterdir():self.assertEqual(p.read_bytes(),(self.o2/p.name).read_bytes())
    def test_rounding(self):
        for n in range(-10000,10001):
            self.assertEqual(snap(n),round(Fraction(n,100))); self.assertEqual(axis(n),round(Fraction(n,100)))
    def test_duplicate_shape_is_not_duplicate_id(self):
        self.compile();self.mutate('bindings.jsonl',lambda b:b.replace(b'"b"',b'"a"'))
        with self.assertRaises(ValueError):self.check()
    def test_hold_forgery(self):
        self.compile();self.mutate('holds.jsonl',lambda b:b.replace(b'DELTA_OUTSIDE_I16',b'COLLAPSED_E5'))
        with self.assertRaises(ValueError):self.check()
    def test_resealed_extent_swap(self):
        self.compile();self.mutate('TYPE20.NON_DRIVABLE.labparts',lambda b:b'\0\0\0\0'+b[4:])
        with self.assertRaises(ValueError):self.check()
    def test_unbound_input_or_relabel(self):
        self.compile()
        with self.assertRaises(ValueError):verify(self.src,self.out,777,self.pin)
        with self.assertRaises(ValueError):verify(self.src,self.out,1,'d'*64)
        with self.assertRaises(FileExistsError):self.compile()
        p=self.out/'manifest.json';m=json.loads(p.read_bytes());m['native_atlas']=True;p.write_text(json.dumps(m))
        with self.assertRaises(ValueError):self.check()
    def test_unexpected_file(self):
        self.compile();(self.out/'other').write_text('other edition')
        with self.assertRaises(ValueError):self.check()
if __name__=='__main__':unittest.main()
