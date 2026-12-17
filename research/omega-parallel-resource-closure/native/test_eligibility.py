import unittest
from eligibility import ISO, MP0, review

class Test(unittest.TestCase):
    def setUp(self):
        self.doc = dict(role='original',image_sha256=ISO,mp0_sha256=MP0,
                        stationary=True,unmodified=True,environment='NCDR1500',
                        events=[dict(event=e,session=s,provider=1,identity=1,bytes_read=1)
                                for s in (1,2) for e in ('open','read','register','version','address','close')])
    def test_scope(self):
        self.assertEqual(review(self.doc),'PHYSICAL_REVIEW_ONLY')
        self.doc['environment']='WinCE2.12_SH4_stock'
        self.assertEqual(review(self.doc),'SOFTWARE_REVIEW_ONLY')
    def test_alias(self):
        for i,key in [(0,'session'),(1,'bytes_read'),(2,'identity'),(4,'provider')]:
            for bad in (True,1.0,' '):
                with self.subTest(key=key,bad=bad),self.assertRaises(ValueError):
                    self.doc['events'][i][key]=bad
                    review(self.doc)
                self.doc['events'][i][key]=1
    def test_wrong_control(self):
        self.doc['image_sha256']='0'*64
        with self.assertRaises(ValueError):review(self.doc)
