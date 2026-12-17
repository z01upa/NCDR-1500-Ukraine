import copy
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
from mp0_crosswalk import bind, sha
from osm_lab import derive, run
from prometheus_geometry import container,link

SOURCE=b"""<osm version="0.6">
<node id="1" lat="1" lon="1"/>
<node id="2" lat="1" lon="1.0000001"/>
<node id="3" lat="1.002" lon="1.002"/>
<node id="4" lat="1.003" lon="1.003"/>
<way id="11"><nd ref="3"/><nd ref="1"/><tag k="highway" v="residential"/></way>
<way id="12"><nd ref="2"/><nd ref="4"/><tag k="highway" v="residential"/></way>
</osm>"""


class Crosswalk(unittest.TestCase):
    def setUp(self):
        self.blob,self.receipt=run(None,SOURCE,budget=8000,lab_long_s4=True,lab_coincident_s0=True)

    def test_direction_and_distinct_heads(self):
        summary,rows=bind(SOURCE,self.blob,self.receipt)
        self.assertEqual(summary["logical_edges"],2)
        self.assertEqual(rows[0][:5],[11,0,3,1,False])
        self.assertEqual(rows[1][:5],[12,0,2,4,True])
        self.assertNotEqual(rows[0][5],rows[1][5])

    def test_reject_single_source_byte_and_hashed_ledger_edit(self):
        with self.assertRaisesRegex(ValueError,"pin mismatch"):
            bind(SOURCE+b" ",self.blob,self.receipt)
        marked=copy.deepcopy(self.receipt)
        marked["source"]["retained_way_segment_node_ids"].reverse()
        with self.assertRaisesRegex(ValueError,"occurrence or graph"):
            bind(SOURCE,self.blob,marked)

    def test_reject_coordinate_equal_alias_with_recomputed_hash(self):
        xy,*_=derive(SOURCE,lab_long_s4=True,lab_coincident_s0=True)
        blob,_=container(link(xy,[(1,4),(2,3)],{k:"lab-0" for k in xy},
                              lab_long_s4=True,lab_coincident_s0=True))
        marked=copy.deepcopy(self.receipt)
        marked["artifact"]["sha256"]=sha(blob)
        with self.assertRaisesRegex(ValueError,"unexpected S5 order or source edge"):
            bind(SOURCE,blob,marked)


if __name__=="__main__":
    unittest.main()
