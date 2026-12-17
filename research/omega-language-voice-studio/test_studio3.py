from io import BytesIO
import json
import tempfile
from pathlib import Path
import unittest
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape
from zipfile import ZipFile

from cid_assets import palette_default
from cid_font_coverage import bilingual_font
from dictionary_tab import checked_profile,coverage,save_new
from lk841_draft import draft,independent
from lk841_editor import load
from studio_profile import pack, unpack
from voice_tools import base

def xml(rows):
    return ('<?xml version="1.0" encoding="utf-8"?>\n<Dictionary>\n'+
           ''.join(f'<V>{escape(x)}</V>\n' for x in rows)+'</Dictionary>\n').encode()

def synthetic():
    src=xml(['Direction [br:][font:Large]%d °C','Please wait…','Choose %s']+
            [f'Item {i}' for i in range(3,1344)])
    idx=xml([f'ID_TEST_{i:04d}' for i in range(1344)])
    return src,idx,load(idx,src)

class Studio3(unittest.TestCase):
    def test_1344_export_three_and_load(self):
        src,idx,data=synthetic()
        profile,kind,_=draft(data,idx,src,{'Direction':'Напрямок','Choose':'Виберіть',**{f'Item {i}':f'Пункт {i}' for i in range(3,1344)}},
                             {1:'Зачекайте…'})
        self.assertEqual(coverage(profile),{'uk':1344,'latin':1344,'short':1344})
        self.assertEqual(kind['ID_TEST_0001'],'manual')
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'out'
            manifest=independent(data,idx,src,profile,path)
            self.assertEqual(len(manifest),3)
            self.assertEqual(ET.parse(path/'uk.LAB.xml').getroot()[0].text,'Напрямок [br:][font:Large]%d °C')
            self.assertEqual(ET.parse(path/'latin.LAB.xml').getroot()[0].text,'Napriamok [br:][font:Large]%d °C')
            with self.assertRaises(FileExistsError):save_new(path/'uk.LAB.xml',b'no')

    def test_project_roundtrip_and_failure(self):
        src,idx,data=synthetic()
        f,p,s=bilingual_font(),palette_default(),base()
        profile,_,_=draft(data,idx,src,{})
        one=pack(f,p,s,profile)
        self.assertEqual(one,pack(f,p,s,profile))
        self.assertEqual(unpack(one,data,idx,src),(f,p,s,profile,None))
        with ZipFile(BytesIO(one)) as z:self.assertNotIn('dict_en-gb.xml',z.namelist())
        with self.assertRaises(ValueError):unpack(one)
        with self.assertRaises(ValueError):unpack(one,data,idx,src+b' ')
        with self.assertRaises(ValueError):checked_profile(dict(profile,rows={'ID_TEST_0002':{'uk':'Обрати'}}),data,idx,src)
        with self.assertRaises(ValueError):checked_profile(dict(profile,rows={'ID_TEST_0002':{'latin':'Обрати %s'}}),data,idx,src)
        with self.assertRaises(ValueError):checked_profile(dict(profile,rows={'ID_TEST_0000':{'uk':'Обрати [font:Large][br:]%d °C'}}),data,idx,src)

if __name__=='__main__':
    unittest.main()
