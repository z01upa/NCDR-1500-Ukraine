import unittest
import xml.etree.ElementTree as independent
from lk841_editor import load, transliterate


class DictionaryTests(unittest.TestCase):
    def setUp(self):
        self.idx=b"<Dictionary><V>Foo</V><V>Blank</V><V>Coin</V></Dictionary>"
        self.src=(b'\xef\xbb\xbf<?xml version="1.0" encoding="UTF-8"?>\r\n'
                  b'<!-- synthetic --><Dictionary id="base">\r\n'
                  b'<V quoted="a>b">Detected &amp; %s[font:Large][tab:15][br:]%d&#10;Exit</V>\r\n'
                  b'<V/>\r\n<V>100%%</V>\r\n</Dictionary>\r\n')
        self.doc=load(self.idx,self.src,3)
        self.overlay={"Foo":"Виявлено & %s[font:Large][tab:15][br:]%d\nВихід","Coin":"Заряд 100%%"}

    def test_byte_identity_empty_overlay(self):
        self.assertEqual(self.doc.export({},allow_partial=True),self.src)

    def test_independent_decode_order_and_literal_markup(self):
        out=self.doc.export(self.overlay)
        self.assertEqual([n.text for n in independent.fromstring(out)],
                         [self.overlay["Foo"],None,self.overlay["Coin"]])
        self.assertIn(b'<V quoted="a>b">',out)
        self.assertIn(b"\r\n<V/>\r\n<V>",out)
        self.assertIn(b'<!-- synthetic --><Dictionary id="base">\r\n',out)
        self.assertTrue(out.startswith(b'\xef\xbb\xbf'))
        self.assertEqual(self.doc.rows[0].position,0)
        self.assertEqual(self.doc.rows[0].key,"Foo")

    def test_reject_missing_extra_control_and_invalid_text(self):
        for overlay in ({"Foo":self.overlay["Foo"]},
                        {**self.overlay, "NotInIndex":"зайве"},
                        {**self.overlay, "Coin":"Заряд 100%"},
                        {**self.overlay, "Foo":self.overlay["Foo"].replace("[tab:15]","[tab:14]")},
                        {**self.overlay, "Foo":self.overlay["Foo"].replace("%s","%d")},
                        {**self.overlay, "Foo":self.overlay["Foo"].replace("\n"," ")},
                        {**self.overlay, "Foo":self.overlay["Foo"]+"\x00"}):
            with self.subTest(overlay=overlay),self.assertRaises(ValueError):
                self.doc.export(overlay)

    def test_reject_bad_structures(self):
        for xml in (b'<Other><V>Yes</V></Other>',
                    b'<Dictionary><V><X/></V></Dictionary>',
                    b'<Dictionary><V>One<!-- context -->two</V></Dictionary>',
                    b'<!DOCTYPE Dictionary [<!ENTITY local SYSTEM "file:///x">]><Dictionary><V>&local;</V></Dictionary>',
                    b'<?xml version="1.0" encoding="ISO-8859-1"?><Dictionary><V>Hi</V></Dictionary>'):
            with self.subTest(xml=xml),self.assertRaises(ValueError):
                load(b'<Dictionary><V>A</V></Dictionary>',xml,1)
        with self.assertRaises(ValueError):
            load(b'<Dictionary><V>A</V><V>A</V><V>B</V></Dictionary>',self.src,3)

    def test_uatokens_and_discovery(self):
        out=self.doc.export({k:transliterate(v) for k,v in self.overlay.items()})
        self.assertEqual(independent.fromstring(out)[0].text,
                         "Vyiavleno & %s[font:Large][tab:15][br:]%d\nVykhid")
        self.assertEqual(transliterate("Їжак, Євген, Ґанок, Юлія, Яна, Йосип"),
                         "Yizhak, Yevhen, Ganok, Yuliia, Yana, Yosyp")
        desc=load(b'<Dictionary><V>K</V></Dictionary>', '<Dictionary><V>Ø°…“”</V></Dictionary>'.encode(),1)
        with self.assertRaises(ValueError):
            desc.export({"K":"°…“”"})


if __name__=="__main__":
    unittest.main()
