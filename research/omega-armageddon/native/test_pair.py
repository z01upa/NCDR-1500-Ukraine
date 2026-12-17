import unittest
import pair

class Pair(unittest.TestCase):
    def setUp(self):
        self.docs=[]
        for role,iso,graph,log in [('original',pair.BNL_ISO,pair.BNL_MP0,'a'*64),
                                    ('candidate','1'*64,'2'*64,'b'*64)]:
            self.docs.append(dict(role=role,image_sha256=iso,mp0_sha256=graph,recording_sha256=log,
                setup_sha256=pair.sha256(b'test').hexdigest(),environment='NCDR1500',stationary=True,
                unmodified=True,events=[dict(event=k,success=True,provider_status=0,value=0)
                   for k in ['open','read','register','version','address','close']*2]))
    def review(self):
        return pair.review(*self.docs,b'test','1'*64,'2'*64)
    def test_never_grants(self):
        self.assertEqual(self.review(),'MANUAL_REVIEW_ONLY; NO_GO')
    def test_distinct_capture_and_environment(self):
        for field, value in [('recording_sha256','a'*64),('environment','WinCE2.12_SH4_stock'),
                             ('setup_sha256','e'*64),('mp0_sha256','9'*64),('stationary',1)]:
            with self.subTest(field=field):
                self.setUp()
                self.docs[1][field]=value
                with self.assertRaises(ValueError):self.review()
    def test_version_drift(self):
        for field,value in [('provider_status',False),('value',False),('value','0'),('value',1)]:
            self.setUp()
            self.docs[0]['events'][9][field]=value
            with self.assertRaises(ValueError):self.review()
