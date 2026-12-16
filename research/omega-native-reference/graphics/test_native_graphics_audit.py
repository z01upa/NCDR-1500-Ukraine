import tempfile, unittest
from pathlib import Path
from native_graphics_audit import role,directory

class Tests(unittest.TestCase):
    def test_target_roles(self):
        self.assertEqual(role('/DB/BNLZ.FEA;1'),'FEA')
        self.assertEqual(role('/VOICE/example.dat'),'VOICE')
        self.assertIsNone(role('/DB/example.dat'))
    def test_unknown_and_malformed(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)
            (base/'x.FEA').write_bytes(b'garbage')
            (base/'x.PDX').write_bytes(b'garbage')
            (base/'x.MG1').write_bytes(b'garbage')
            res=directory(base)
            self.assertEqual(res['release'],'NO_GO')
            self.assertEqual([r.get('codec_exception') for r in res['resources']],
                             ['error',None,'ValueError'])
    def test_link_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)
            (base/'x.FEA').symlink_to('absent')
            with self.assertRaises(ValueError):directory(base)
