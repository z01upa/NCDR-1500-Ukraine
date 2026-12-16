import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(sys.argv.pop(1))/"evidence/omega-atlas/factory"))
from atlas_region import label,validate
from retained_names import digest,preflight

def fixture(names):
    xml=('<osm>'+''.join(f'<way id="{i}"><nd ref="{i+10}"/><nd ref="{i+11}"/><tag k="name" v="{n}"/></way>' for i,n in enumerate(names,1))+'</osm>').encode()
    return xml,dict(source_sha256=digest(xml),retained_way_segment_node_ids=[[i,0,i+10,i+11] for i in range(1,len(names)+1)])

class Gate(unittest.TestCase):
    def check(self,names,ov=None):
        return preflight(*fixture(names),ov or {},label,validate,'uk')

    def test_collision(self):
        r=self.check(['вулиця Миру','Миру вулиця'])
        self.assertEqual((r['status'],r['collision_segments']),('BLOCKED',2))

    def test_unsupported(self):
        self.assertEqual(self.check(['Счастыe'])['unsupported_segments'],1)

    def test_reviewed_distinct_keys(self):
        r=self.check(['вулиця Миру','Миру вулиця'],{'Миру вулиця':'TEST SECOND STREET'})
        self.assertEqual(r['status'],'KEYS_UNIQUE_NOT_NATIVE_PROOF')

    def test_no_override_for_unretained_name(self):
        with self.assertRaisesRegex(ValueError,'not an exact retained'):
            self.check(['вулиця Миру'],{'Not retained':'OTHER'})

    def test_wrong_revision(self):
        xml,r=fixture(['вулиця Миру'])
        with self.assertRaisesRegex(ValueError,'source revision'):
            preflight(xml+b' ',r,{},label,validate,'uk')

if __name__=='__main__':unittest.main()
