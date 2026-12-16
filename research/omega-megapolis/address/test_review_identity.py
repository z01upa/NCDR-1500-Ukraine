import unittest
from review_identity import witness
class Gate(unittest.TestCase):
    def check(self,patch=None,extra=(),foreign=False):
        r=dict(id=1,version=2,kind='associatedStreet',street={1,2},houses={('n',7)},name='X',name_uk='X')
        r.update(patch or {})
        return witness('A',{'X':{1},'Y':{2}},[r,*extra],{1:'X',2:'Y',**({3:'Z'} if foreign else {})},lambda s:'A')
    def test_positive_review_only(self):self.assertFalse(self.check()[0]['apply'])
    def test_partial(self):self.assertEqual(self.check({'street':{1}})[1],'missing_or_competing_full_relation')
    def test_competing_partial(self):self.assertEqual(self.check(extra=[dict(id=2,kind='street',street={2})])[1],'competing_partial_relation')
    def test_no_houses(self):self.assertEqual(self.check({'houses':set()})[1],'no_address_members')
    def test_conflicting_names(self):self.assertEqual(self.check({'name_uk':'Y'})[1],'relation_name_conflict_or_missing')
    def test_foreign_street(self):self.assertEqual(self.check({'street':{1,2,3}},foreign=True)[1],'foreign_retained_street_member')
if __name__=='__main__':unittest.main()
