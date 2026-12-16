import unittest
from lifecycle import audit,compare,STEPS
def fixture():
    events=[]
    for i in range(12):
        events.append(dict(event=STEPS[i%6],provider='test',success=True,offset=i,
          session=str(i//6),open_mode='cold' if i<6 else 'reopen',
          resource='MP0',bytes_read=1,mp0_sha256='a'*64,identity='test-id',value=0,
          source='stock_menu' if i%6==4 else 'registered_provider',match='test-address'))
    return dict(role='original',environment='NCDR1500',stationary=True,unmodified=True,
       events=events,recording_sha256='r',mp0_sha256='a'*64,image_sha256='i',expected_address='test-address')
class Test(unittest.TestCase):
    def test_no_promotion(self):
        self.assertFalse(audit(fixture(),'original','i','r')['native_accepted'])
    def test_bad_captures(self):
        for i,k,v in [(3,'source','internal_rm'),(4,'source','host_adapter'),(2,'provider','other'),
            (5,'success',False),(6,'session','0'),(7,'bytes_read',0),(9,'value',1),(10,'match','other')]:
            d=fixture();d['events'][i][k]=v
            with self.subTest(k=k), self.assertRaises(ValueError):audit(d,'original','i','r')
    def test_isolated_version(self):
        d=fixture();d['events']=d['events'][3:4]
        with self.assertRaises(ValueError):audit(d,'original','i','r')
    def test_reused_capture(self):
        with self.assertRaises(ValueError):compare(fixture(),fixture())
