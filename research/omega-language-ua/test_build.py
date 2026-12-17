import unittest
from pathlib import Path
from build import ALPHABET,build,glyphs,lexicon

class Demo(unittest.TestCase):
    def test_reproducible_and_bounded(self):
        a,f,terms=build()
        self.assertEqual(a,build()[0])
        self.assertEqual(len(f['glyphs']),84)
        self.assertEqual(len(terms),57)
        self.assertTrue(set(ALPHABET+ALPHABET.lower())<=set(f['glyphs']))
        self.assertIn(b"connect-src 'none'",a)
        self.assertNotIn(b'<script src=',a)
    def test_reject_changed_glyph_and_malformed_lexicon(self):
        s=Path(__file__).with_name('glyph_rows.txt').read_text(encoding='utf8')
        with self.assertRaises(ValueError):
            glyphs('\n'.join(x for x in s.splitlines() if not x.startswith('Ґ ')))
        with self.assertRaises(ValueError):
            glyphs(s+'\nІ 00 00 00 00 00 00 00 00 04')
        with self.assertRaises(ValueError):
            lexicon('key\tarea\ten\tuk\tstatus\nfoo\tCID\tFoo\tТест\tscript_only')
    def test_reference_languages_and_voice_are_not_mapped(self):
        _,_,rows=build()
        voice=[r for r in rows if r['area']=='VOICE']
        self.assertEqual(len(voice),10)
        self.assertTrue(all(r['status']=='script_only' for r in voice))

if __name__=='__main__':
    unittest.main()
