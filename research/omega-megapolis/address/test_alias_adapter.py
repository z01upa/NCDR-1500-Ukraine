import unittest
from alias_adapter import plan_aliases,derive_manifest_fields,digest

class Gate(unittest.TestCase):
    def setup(self):
        self.names={1:'X',2:'Y'}
        self.rows=[[1,0,10,11],[1,1,11,12],[2,0,12,13]]
        self.rels=[dict(id=1,version=2,kind='associatedStreet',street={1,2},houses={('n',7)},name='X',name_uk='X')]
        self.manifest=dict(source_sha256='A',relation_source_sha256='B',
             groups=[dict(key='A',relation_id=1,relation_version=2,canonical_name='X',
                retained_way_sha256=digest([1,2]),retained_segment_sha256=digest(self.rows))])
    def plan(self):
        return plan_aliases(self.names,self.rows,lambda s:'A' if s in 'XYZ' else 'B',self.rels,self.manifest,source_sha='A',relation_source_sha='B')
    def test_approved(self):
        self.setup()
        p=self.plan()
        self.assertEqual(p['original_name_by_way'],{1:'X',2:'Y'})
        self.assertEqual(p['admitted']['A']['way_segments'],self.rows)
        self.assertEqual(derive_manifest_fields(p,{1:2,2:1}),{'A':3})
    def test_changed_version(self):
        self.setup();self.rels[0]['version']=3
        with self.assertRaisesRegex(ValueError,'version'):self.plan()
    def test_missing_way(self):
        self.setup();self.rels[0]['street'].remove(2)
        with self.assertRaisesRegex(ValueError,'alias not supported'):self.plan()
    def test_extra_way(self):
        self.setup();self.rels[0]['street'].add(3)
        with self.assertRaisesRegex(ValueError,'alias not supported'):self.plan()
    def test_third_crossing(self):
        self.setup();self.names[3]='Z';self.rows.append([3,0,11,99])
        with self.assertRaisesRegex(ValueError,'alias not supported'):self.plan()
    def test_unresolved_not_buildable(self):
        self.setup();self.manifest['groups']=[]
        with self.assertRaisesRegex(ValueError,'unresolved'):derive_manifest_fields(self.plan(),{1:2,2:1})
    def test_changed_segment(self):
        self.setup();self.rows[-1][-1]=14
        with self.assertRaisesRegex(ValueError,'segment change'):self.plan()
if __name__=='__main__':unittest.main()
