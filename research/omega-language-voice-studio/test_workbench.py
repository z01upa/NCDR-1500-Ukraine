import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from zipfile import ZipFile

import cid_assets as c
import headunit_dict as h
import voice_tools as v
from workbench import assemble,validate_bundle

class FontTests(TestCase):
    def test_roundtrip_and_non_ukrainian_stability(self):
        original=c.author_font()
        self.assertEqual(c.import_bdf(c.export_bdf(original)),original)
        original['glyphs']['A']=[14,17,17,31,17,17,17,0,0]
        changed=c.set_pixel(original,'Ї',0,0,True)
        self.assertEqual(changed['glyphs']['Ї'][0],original['glyphs']['Ї'][0]|16)
        self.assertEqual({k:s for k,s in original['glyphs'].items() if k!='Ї'},
                         {k:s for k,s in changed['glyphs'].items() if k!='Ї'})
        with self.assertRaises(ValueError):c.set_pixel(original,'A',0,0,True)
        with self.assertRaises(ValueError):c.import_bdf(c.export_bdf(original).replace(b'BITMAP\n',b'BITMAP\n01\n',1))

    def test_day_night_and_warning_contrast(self):
        p=c.palette_default(); r=c.palette_set(p,'night','accent','#AA44bb')
        self.assertEqual(r['day'],p['day']);self.assertEqual(r['night']['accent'],'#AA44BB')
        with self.assertRaises(ValueError):c.palette_set(p,'day','warning',p['day']['background'])

    def test_indexed_logo_lossless(self):
        from PIL import Image
        x=Image.new('RGB',(166,166),'#080808');x.putpixel((7,9),(22,73,19))
        buf=io.BytesIO();x.save(buf,format='PNG')
        a,n=c.logo_prepare(buf.getvalue())
        self.assertEqual(n,2)
        self.assertEqual(Image.open(io.BytesIO(a)).convert('RGB').tobytes(),x.tobytes())
        self.assertEqual(c.logo_prepare(a)[0],a)
        b=io.BytesIO();Image.new('RGBA',(166,166),(0,0,0,15)).save(b,format='PNG')
        with self.assertRaises(ValueError):c.logo_prepare(b.getvalue())

class BundleTests(TestCase):
    def test_plain_bundle_and_tampering(self):
        with TemporaryDirectory() as d:
            p=Path(d)/'ok.zip';q=Path(d)/'bad.zip'
            data={'cid-font.json':c.dumps(c.author_font()),'cid-palettes.json':c.dumps(c.palette_default())}
            self.assertEqual(assemble(p,data),validate_bundle(p))
            with ZipFile(p) as a,ZipFile(q,'x') as b:
                for n in a.namelist():
                    raw=a.read(n)
                    b.writestr(n,raw+(b' ' if n=='cid-font.json' else b''))
            with self.assertRaises(ValueError):validate_bundle(q)
    def test_script_override_has_no_native_ids(self):
        s=v.edit(v.base(),'roundabout_2','На кільці оберіть другий з’їзд.')
        self.assertEqual(s['version'],2)
        self.assertEqual(len(v.validate(s)),84)
        self.assertEqual(v.validate(s)['roundabout_2'],s['overrides']['roundabout_2'])
        for key,text in [('no_such_id','Фраза'),('left','абв '*30),('left',''),('left','no Ukrainian')]:
            with self.assertRaises(ValueError):v.edit(s,key,text)

class HeadunitTests(TestCase):
    def test_bound_positional_schema(self):
        def wrap(rows):return ('<Dictionary>'+''.join(f'<V>{x}</V>' for x in rows)+'</Dictionary>').encode()
        r={k:wrap(['тест [br:]']*1344) for k in h.NAMES}
        keys=['BC_Setup_LanguageMessage_ErrorReadCD']+list(map(str,range(1343)))
        r['dict_index.xml']=wrap(keys)
        result=h.inspect(r,b'<Page><Literal>BC_Setup_LanguageMessage_ErrorReadCD</Literal></Page>')
        self.assertFalse(result['known_lk841_hash_match'])
        self.assertEqual(result['read_cd_error_index'],0)
        self.assertEqual(result['positions'],1344)
        r['dict_index.xml']=wrap(['duplicate']*1344)
        with self.assertRaises(ValueError):h.inspect(r)
        with self.assertRaises(ValueError):h.values(b'<!DOCTYPE Dictionary><Dictionary/>')
