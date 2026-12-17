from hashlib import sha256
import unittest
from metric_ledger import canon, metric_rows


class MetricLedger(unittest.TestCase):
    src = b'<osm><node id="10" lat="1" lon="2"/><node id="11" lat="2" lon="2"/><way id="8"><nd ref="10"/><nd ref="11"/></way></osm>'
    mp0 = b'authored fixture'

    def case(self, records=None):
        rows = records if records is not None else [[8,0,10,11,False,[0,1],[1,2],
                                   [[0,3,[False,1],[True,0]],[1,4,[True,3],[False,2]]]]]
        p = dict(source=sha256(self.src).hexdigest(),mp0=sha256(self.mp0).hexdigest())
        summary=dict(schema='mp0-physical-crosswalk-v1',source_sha256=p['source'],mp0_sha256=p['mp0'],
                     records_sha256=sha256(canon(rows)).hexdigest(),logical_edges=1,physical_s5=2,reciprocal_pairs=1)
        cross=canon(dict(summary=summary,records=rows)); p['crosswalk']=sha256(cross).hexdigest()
        return self.src,self.mp0,cross,p,lambda a,b:100 if a==(1.,2.) and b==(2.,2.) else 0

    def test_copy_equality_and_no_format_word(self):
        report,rows=metric_rows(*self.case())
        self.assertEqual(rows,[[0,3,8,0,10,11,100],[1,4,8,0,10,11,100]])
        self.assertEqual(report['total_logical_mm'],100)
        self.assertFalse(report['native_serialized'])

    def test_reject_identity_and_revised_mp0(self):
        args = self.case([[8,0,11,10,True,[0,1],[1,2],[[0,3,[],[]],[1,4,[],[]]]]])
        with self.assertRaisesRegex(ValueError,'occurrence'):
            metric_rows(*args)
        args = self.case([[8,0,10,11,True,[0,1],[1,2],[[0,3,[],[]],[0,3,[],[]]]]])
        with self.assertRaisesRegex(ValueError,'non-unique'):
            metric_rows(*args)
        a,b,c,p,d=self.case()
        with self.assertRaisesRegex(ValueError,'pins'):
            metric_rows(a,b+b,c,p,d)
        with self.assertRaisesRegex(ValueError,'nonphysical'):
            metric_rows(a,b,c,p,lambda *_: 0)
