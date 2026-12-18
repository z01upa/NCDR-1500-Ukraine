"""Synthetic author-search controls; never represent a real place/route."""
import unittest
from shapely.geometry import box
from shapely.prepared import prep
from struct import pack

from dual_search import city_owner,compile_bound,exact_edges,name_policy,parse_source

def table():
    records=b"".join(pack("<I30x36s108x",i,name) for i,name in enumerate((b"KHARKIV",b"PISOCHYN")))
    return b"SIEMENS\0"+bytes(76)+pack("<HII",3,2,94+len(records))+records

def setup_data():
    cities=(prep(box(0,0,1,1)),prep(box(1,0,2,1)))
    coords={10:(.1,.4),11:(.2,.5),12:(1.1,.4),13:(1.2,.5),14:(.9,.6),15:(1.2,.6),16:(.2,.8),17:(.4,.8)}
    nodes={i:(xy,tuple(round(x*100000) for x in xy)) for i,xy in coords.items()}
    g=[dict(nodes=range(8),coordinates=[v[1] for v in nodes.values()],
            secondary={},edges=[dict(ends=[(0,i),(0,j)]) for i,j in ((0,1),(2,3),(4,5),(6,7))])]
    source=b"""<osm>
      <node id="10" lon=".1" lat=".4"/><node id="11" lon=".2" lat=".5"/>
      <node id="12" lon="1.1" lat=".4"/><node id="13" lon="1.2" lat=".5"/>
      <node id="14" lon=".9" lat=".6"/><node id="15" lon="1.2" lat=".6"/>
      <node id="16" lon=".2" lat=".8"/><node id="17" lon=".4" lat=".8"/>
      <way id="101" version="2"><nd ref="10"/><nd ref="11"/><tag k="name" v="SAME"/></way>
      <way id="102" version="3"><nd ref="12"/><nd ref="13"/><tag k="name" v="SAME"/></way>
      <way id="103" version="4"><nd ref="14"/><nd ref="15"/><tag k="name" v="BOUNDARY"/></way>
      <way id="104" version="1"><nd ref="16"/><nd ref="17"/><tag k="name" v="BETA"/></way>
      </osm>"""
    ledger=[[101+i,0,10+2*i,11+2*i,True,[0,2*i],[0,2*i+1],[[0,i,[0,2*i],[0,2*i+1]]]] for i in range(4)]
    return cities,source,ledger,g

class DualTests(unittest.TestCase):
    def test_no_nearest_boundary(self):
        city,_,_,_=setup_data()
        self.assertEqual(city_owner(city,((.9,.1),(1,.1))),0)
        self.assertIsNone(city_owner(city,((.9,.1),(1.1,.1))))
        self.assertIsNone(city_owner(city,((1,.1),(1,.2))))

    def test_source_to_two_distinct_road_references(self):
        cities,source,ledger,graph=setup_data()
        nodes,ways=parse_source(source,ledger)
        p,rows,counts,readback=compile_bound(table(),cities,nodes,exact_edges(ledger,nodes,ways,graph))
        self.assertEqual(set(p),{"CT","CL","RT","RL","RD"})
        self.assertEqual(readback["repeated_keys_in_distinct_cities"],1)
        self.assertEqual(counts["not_wholly_within_one_settlement"],1)
        self.assertEqual(counts["rd_bound_physical_s5"],3)
        self.assertEqual([r[5:7] for r in rows],[[0,1],[1,2],[0,0]])

    def test_stale_slot_even_when_in_range(self):
        _,source,ledger,graph=setup_data()
        nodes,ways=parse_source(source,ledger)
        ledger[0][7][0][1]=1
        with self.assertRaisesRegex(ValueError,"endpoint record differs"):
            list(exact_edges(ledger,nodes,ways,graph))

    def test_distinct_source_literals_not_folded_to_one_street(self):
        cities,source,ledger,graph=setup_data()
        # Keep a unique additional street in the first city, so conflict is omitted (not fatal).
        source=source.replace(b'v="BETA"',b'v="I"').replace(b'k="name" v="SAME"/></way>\n      <way id="102"',
             'k="name" v="І"/></way>\n      <way id="102"'.encode())
        source=source.replace(b"</osm>", b"""<node id="18" lon=".1" lat=".2"/>
          <node id="19" lon=".2" lat=".2"/><way id="105" version="1">
            <nd ref="18"/><nd ref="19"/><tag k="name" v="UNIQUE"/></way></osm>""")
        graph[0]["nodes"]=range(10)
        graph[0]["coordinates"].extend(((10000,20000),(20000,20000)))
        graph[0]["edges"].append(dict(ends=[(0,8),(0,9)]))
        ledger.append([105,0,18,19,True,[0,8],[0,9],[[0,4,[0,8],[0,9]]]])
        nodes,ways=parse_source(source,ledger)
        _,rows,counts,_=compile_bound(table(),cities,nodes,exact_edges(ledger,nodes,ways,graph))
        self.assertEqual(counts["ambiguous_search_keys"],1)
        self.assertEqual(counts["occurrences_with_ambiguous_keys"],2)
        self.assertEqual([r[0] for r in rows],[102,105])

    def test_normalization_is_narrow_author_policy(self):
        self.assertEqual(name_policy("Космічна вулиця"),("КОСМІЧНА",b"KOSMICHNA"))
        self.assertEqual(name_policy("вулиця Космічна"),("КОСМІЧНА",b"KOSMICHNA"))
        self.assertIsNone(name_policy("Ъ"))
        self.assertIsNone(name_policy("A"*37))

if __name__=="__main__":
    unittest.main()
