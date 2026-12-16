"""Synthetic parser unit tests only. Never arm or imply device acceptance."""
import unittest,json
from drawn_capture import audit,digest
def test_data():
    frames=[b'\x89PNG\r\n\x1a\n'+bytes([i]) for i in range(2)]
    raw=b''; events=[None]*12; menu=[]
    for i,frame in enumerate(frames):
        row=dict(event='menu_drawn',source='stock_menu',session=str(i),provider='p',selection='MARKT',
                 frame_sha256=digest(frame),visible_rows=['MARKT','OTHER'],visible_count=2,total_count=3)
        events[4+6*i]=dict(offset=len(raw),session=str(i),provider='p',match='MARKT')
        raw+=json.dumps(row).encode()+b'\n'
        menu.append(dict(source_event=row))
    return dict(events=events),raw,menu,frames
class Tests(unittest.TestCase):
    def test_valid_fixture_always_no_go(self):
        self.assertEqual(audit(*test_data())['status'],'NO_GO')
    def test_source_mismatch(self):
        d,r,m,f=test_data(); m[1]['source_event']['total_count']=11
        with self.assertRaisesRegex(ValueError,'source event mismatch'): audit(d,r,m,f)
    def test_bad_offset(self):
        d,r,m,f=test_data(); d['events'][4]['offset']=1
        with self.assertRaisesRegex(ValueError,'line boundary'):audit(d,r,m,f)
    def test_reused_frame(self):
        d,r,m,f=test_data(); m[1]['source_event']['frame_sha256']=digest(f[0]); f[1]=f[0]
        r=b''.join(json.dumps(x['source_event']).encode()+b'\n' for x in m)
        with self.assertRaisesRegex(ValueError,'reused'):audit(d,r,m,f)
    def test_capacity_masquerades_as_visible_count(self):
        d,r,m,f=test_data(); m[1]['source_event']['visible_count']=24
        r=b''.join(json.dumps(x['source_event']).encode()+b'\n' for x in m)
        with self.assertRaisesRegex(ValueError,'visible count'):audit(d,r,m,f)
if __name__=='__main__':unittest.main()
