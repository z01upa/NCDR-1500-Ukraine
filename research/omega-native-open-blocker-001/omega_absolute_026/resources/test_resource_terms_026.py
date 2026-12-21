import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
import resource_terms_026 as r

class SearchTerms(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
        d=Path(self.t.name);self.geo=d/'geo.sqlite';self.out=d/'held'
        with sqlite3.connect(self.geo) as db:
            db.execute('create table ways(id integer primary key,name text,tags text)')
            db.execute('create table meta(k text,v text)')
            db.executemany('insert into meta values(?,?)',{'schema':'omega025-neutral/v1','disposition':'LAB_NON_DRIVABLE_NOT_MP0',
                  'source_sha256':'1'*64,'geometry_sha256':'2'*64,'source_index_sha256':'3'*64,'profile':'unit','layout':'xy'}.items())
            for i,tag in enumerate([{'name':'A','name:en':'Alfa','name:uk':'Назва','name:etymology':'not a street'},
                                {'name':'ALFA','name:en':'Alfa','name:uk-Latn':'A-B','name:de':'excluded'},
                                {'name:en':'B'*46},{'name':'Нова вулиця'}],1):
                db.execute('insert into ways values(?,?,?)',(i,tag.get('name',''),json.dumps(tag)))
        self.pin=r.hfile(self.geo);r.build(self.geo,self.out,self.pin)
    def test_duplicate_source_ways_and_fields(self):
        q=r.query(self.out,'alfa',exact=True)
        self.assertEqual(q['matches'],3)
        self.assertEqual([(row['way_id'],row['field']) for row in q['results']],[(1,'name:en'),(2,'name'),(2,'name:en')])
        self.assertFalse(q['route_target'])
        self.assertEqual(r.query(self.out,'a',limit=1)['matches'],4)
        self.assertTrue(r.query(self.out,'a',limit=1)['truncated'])
    def test_holds_are_independent(self):
        self.assertEqual(r.lookup_way(self.out,4)['aliases'][0]['state'],'NON_ASCII_HELD')
        self.assertEqual(r.lookup_way(self.out,3)['aliases'][0]['state'],'OUTSIDE_SEARCH_WIDTH')
        self.assertEqual(r.lookup_way(self.out,2)['aliases'][-1]['state'],'OUTSIDE_SEARCH_ALPHABET')
        self.assertFalse(any(x['field']=='name:etymology' for x in r.lookup_way(self.out,1)['aliases']))
        with self.assertRaises(ValueError):r.query(self.out,'Нова')
    def test_relabelled_posting_detected_even_with_new_digest(self):
        p=self.out/r.REFS
        with sqlite3.connect(p) as db:db.execute("update aliases set original='Other' where way_id=1 and field='name:en'")
        m=json.loads((self.out/r.RECEIPT).read_text());m['sha256'][r.REFS]=r.hfile(p)
        (self.out/r.RECEIPT).write_text(r.js(m))
        with self.assertRaisesRegex(ValueError,'source name'):r.verify(self.geo,self.out,self.pin)
    def test_broken_node_rejected_after_hash_recomputed(self):
        p=self.out/r.NODES;b=bytearray(p.read_bytes());b[1:5]=b'\0'*4;p.write_bytes(b)
        m=json.loads((self.out/r.RECEIPT).read_text());m['sha256'][r.NODES]=r.hfile(p)
        (self.out/r.RECEIPT).write_text(r.js(m))
        with self.assertRaises(ValueError):r.query(self.out,'a')
    def test_no_new_role_and_no_mixed_input(self):
        with self.assertRaises(ValueError):r.verify(self.geo,self.out,'0'*64)
        with self.assertRaises(ValueError):r.build(self.geo,self.out,self.pin)
        (Path(str(self.geo)+'-wal')).write_bytes(b'live')
        with self.assertRaisesRegex(ValueError,'unsealed'):r.verify(self.geo,self.out,self.pin)
if __name__=='__main__': unittest.main()
