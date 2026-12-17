from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from capture_review import check
from station import DIRECTIONS
from test_station import draft, scan


class CaptureReview(TestCase):
    def fixture(self,dir,change=None):
        vals={'a.mp4':(b'first','recording'),'c.mp4':(b'second','recording'),'p.png':(b'photo','frame')}
        d=draft()
        for i,n in enumerate(('a.mp4','c.mp4')):
            d['sessions'][i]['recording_sha256']=sha256(vals[n][0]).hexdigest()
            d['sessions'][i]['intersections']={}
        d['sessions'][0]['intersections'][DIRECTIONS[0]]=scan(
            dict(frame_sha256=sha256(b'photo').hexdigest(),start=0,rows=['Other']))
        vals['station.json']=(json.dumps(d).encode(),'transcript')
        if change:
            change(vals)
        rows=[]
        for name,(data,role) in vals.items():
            (dir/name).write_bytes(data)
            rows.append(dict(name=name,sha256=sha256(data).hexdigest(),bytes=len(data),role=role))
        manifest=json.dumps(dict(schema='stock-station-captures-1',files=rows)).encode()
        (dir/'manifest.json').write_bytes(manifest)
        return sha256(manifest).hexdigest()

    def test_bound_folder_not_native(self):
        with TemporaryDirectory() as d:
            p=Path(d); pin=self.fixture(p); r=check(p,pin)
            self.assertEqual(r['bound_file_count'],4)
            self.assertEqual(r['analysis']['sessions'][0]['intersections'][DIRECTIONS[0]],'ABSENT')
            self.assertEqual(r['analysis']['sessions'][0]['intersections'][DIRECTIONS[1]],'UNKNOWN')
            self.assertEqual(r['release'],'NO_GO')

    def test_wrong_pin_missing_altered_and_extra(self):
        for fault in ('wrong_pin','frame_byte','transcript_byte','remove_frame','extra'):
            with self.subTest(fault=fault),TemporaryDirectory() as d:
                p=Path(d); pin=self.fixture(p)
                if fault=='wrong_pin': pin='0'*64
                elif fault=='frame_byte': (p/'p.png').write_bytes(b'wrong')
                elif fault=='transcript_byte': (p/'station.json').write_bytes(b'{}')
                elif fault=='remove_frame': (p/'p.png').unlink()
                else: (p/'extra').write_bytes(b'extra')
                with self.assertRaises(ValueError):
                    check(p,pin)

    def test_no_reframing_even_when_rehashed(self):
        for changes in (lambda m:m.update({'p.png':(b'photo','recording')}),
                        lambda m:m.update({'orphan.png':(b'orphan','frame')})):
            with TemporaryDirectory() as d:
                p=Path(d); pin=self.fixture(p,changes)
                with self.assertRaises(ValueError):
                    check(p,pin)
