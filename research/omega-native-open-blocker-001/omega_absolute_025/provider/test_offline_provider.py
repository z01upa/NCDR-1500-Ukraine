import hashlib, json, os, tempfile, unittest
from pathlib import Path
from offline_provider import Provider, probe, SCHEMA, MAX_READ

def h(b): return hashlib.sha256(b).hexdigest()
class TestOfflineEdition(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.d=Path(self.t.name)
        self.data=b'x'*64+bytes(range(251))*26+b'Y'*73
        self.row={'path':'font.bin','key':'FONT','size':len(self.data),'sha256':h(self.data)}
        self.m={'schema':SCHEMA,'edition':'LAB-TEST','kind':'authored-lab','files':[self.row]}
        self.src=self.d/'font.bin'; self.src.write_bytes(self.data)
    def provider(self,raw=None,pin=None):
        p=self.d/'manifest'
        raw=json.dumps(self.m).encode() if raw is None else raw
        p.write_bytes(raw)
        provider=Provider(self.d,p,pin or h(raw))
        self.addCleanup(provider.close)
        return provider
    def test_full_handle_reopen_close_missing_and_eof(self):
        self.assertEqual(len(self.data),6663)
        p=self.provider()
        self.assertEqual(probe(p,'FONT')['remaining_bytes'],6599)
        with p.open('FONT') as a,p.open('FONT') as b:
            self.assertEqual(a.read(64),self.data[:64]);self.assertEqual(b.tell(),0)
            self.assertEqual(a.read(6599),self.data[64:]);self.assertEqual(a.read(64),b'')
            self.assertEqual(a.seek(6652),6652);self.assertEqual(a.read(64),self.data[-11:])
            for val in (-1,6664,True,1.5):
                with self.assertRaises(ValueError):a.seek(val)
            for val in (-1,True,MAX_READ+1):
                with self.assertRaises(ValueError):a.read(val)
        with self.assertRaises(ValueError): a.read(1)
        with self.assertRaises(FileNotFoundError): p.open('not-in-manifest')
        p.close()
        with self.assertRaises(ValueError):p.open('FONT')
    def test_open_snapshot_stable_reopen_rejects_same_size_altered_tail(self):
        p=self.provider()
        with p.open('FONT') as old:
            self.src.write_bytes(self.data[:-1]+b'X')
            self.assertEqual(old.read(6663),self.data)
            with self.assertRaisesRegex(ValueError,'digest'): p.open('FONT')
    def test_truncation_and_extra_byte(self):
        p=self.provider()
        for b in (self.data[:-1],self.data+b'x'):
            self.src.write_bytes(b)
            with self.assertRaisesRegex(ValueError,'size'):p.open('FONT')
    def test_relabel_requires_new_external_pin(self):
        p=self.provider()
        self.m['edition']='OTHER'
        with self.assertRaisesRegex(ValueError,'SHA'):self.provider(pin=p.pin)
    def test_duplicates_unknown_and_escape_rejected(self):
        with self.assertRaisesRegex(ValueError,'duplicate'):self.provider(b'{"edition":1,"edition":2}')
        for bad in ('../font.bin','/tmp/font.bin','./font.bin','bad//font.bin','a\\font.bin'):
            self.row['path']=bad
            with self.assertRaisesRegex(ValueError,'pathname'):self.provider()
        self.row['path']='font.bin'
        self.m['files'].append(self.row)
        with self.assertRaisesRegex(ValueError,'duplicate'):self.provider()
    def test_symlink_not_followed(self):
        (self.d/'link').symlink_to(self.src)
        self.row['path']='link'
        with self.assertRaises(OSError):self.provider().open('FONT')
        (self.d/'nested').symlink_to(self.d)
        self.row['path']='nested/font.bin'
        with self.assertRaises(OSError):self.provider().open('FONT')
    def test_empty_file_and_zero_read(self):
        self.src.write_bytes(b'')
        self.row.update(size=0,sha256=h(b''))
        with self.provider().open('FONT') as f:
            self.assertEqual(f.read(0),b'');self.assertEqual(f.read(64),b'')
if __name__=='__main__':unittest.main()
