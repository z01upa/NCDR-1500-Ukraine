import unittest, os, hashlib, struct, zlib, tempfile, json
from ncdr_mac import graph as g
from pathlib import Path

class GraphTests(unittest.TestCase):
    def setUp(self):
        self.data=dict(format=g.FORMAT,nodes=[dict(id=i) for i in range(4)],edges=[dict(id=190,a=0,b=1),dict(id=19,a=1,b=2)])
    def test_components(self):
        self.assertEqual(g.validate(self.data)['component_count'],2)
        self.assertEqual(g.inspect(self.data,'node:1')['neighbors'],['0','2'])
        self.assertEqual(g.inspect(self.data,'edge:190')['adjacent_edges'],['19'])
    def test_validation(self):
        for v in (dict(id=0),dict(id=4,lon=190,lat=0),dict(id=5,incidence=[3])):
            self.assertFalse(g.validate(dict(self.data,nodes=self.data['nodes']+[v]))['valid'])
        self.data['edges'][0]['a']=55
        self.assertFalse(g.validate(self.data)['valid'])
    def test_loop(self):
        self.data['edges'][0]['b']=0
        self.assertEqual(g.inspect(self.data,0)['incident_edges'],['190','190'])
    def test_xml(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'input.osm'
            p.write_text('<osm><node id="1" lat="50" lon="30"/><node id="2" lat="51" lon="31"/><way id="4"><nd ref="1"/><nd ref="2"/><tag k="highway" v="residential"/><tag k="oneway" v="-1"/></way></osm>')
            graph=g.load_graph(p)
            self.assertTrue(g.validate(graph)['valid'])
            self.assertEqual(graph['edges'][0]['direction'],'reverse')
            self.assertIn('ODbL',graph['attribution'])
            p.write_text('<!DOCTYPE osm><osm/>')
            with self.assertRaises(ValueError): g.load_graph(p)
            p=Path(tmp)/'input.json';p.write_text(json.dumps(graph))
            self.assertEqual(g.load_graph(p),graph)
    def test_bad_header(self):
        with self.assertRaises(ValueError): g.from_block(b'a'*64)
    @unittest.skipUnless(os.environ.get('NCDR_MP0'),'NCDR_MP0 not configured: verified EUZ required')
    def test_reference(self):
        with open(os.environ['NCDR_MP0'],'rb') as f:
            h=hashlib.sha256()
            for part in iter(lambda:f.read(1<<20),b''): h.update(part)
            self.assertEqual(h.hexdigest(),'73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e')
            f.seek(130+24*2738); off,n,m=struct.unpack('<IHH',f.read(8)); f.seek(off)
            raw=zlib.decompressobj().decompress(f.read(m),n+1); self.assertEqual(len(raw),n)
        graph=g.from_block(raw,2738)
        self.assertTrue(g.validate(graph)['valid'])
        self.assertEqual(g.inspect(graph,'edge:190')['adjacent_edges'],['16','19'])
        with self.assertRaises(ValueError): g.inspect(graph,'edge:267')
