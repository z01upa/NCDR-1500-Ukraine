import unittest
from poi_names_ua import poi_label,choose

class Names(unittest.TestCase):
    def test_iotation_and_zgh(self):
        self.assertEqual(poi_label('Єнот Їжак Йод Юнак Якір'), 'YENOT YIZHAK YOD YUNAK YAKIR')
        self.assertEqual(poi_label('Марія Згода'), 'MARIIA ZGHODA')
    def test_nfc_punctuation(self):
        self.assertEqual(poi_label('«І\u0308жак» — №7'), 'YIZHAK NO 7')
    def test_byte_length_after_transliteration(self):
        self.assertEqual(poi_label('Щ'*8+'А'*3), 'SHCH'*8+'AAA')
        with self.assertRaisesRegex(ValueError,'^over_35$'):
            poi_label('Щ'*9)
    def test_missing_format_and_foreign(self):
        for raw,status in [('«»','empty'),('','missing'),('Х\u200b','control'),('Х☃','unsupported')]:
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError,'^'+status+'$'):
                poi_label(raw)
    def test_no_implicit_alternate_or_truncation(self):
        self.assertEqual(choose({'name:en':'A'*36,'name:uk':'Ліс','name':'Пріс'}), 'LIS')
        with self.assertRaisesRegex(ValueError,'^over_35$'):
            choose({'name':'Щ'*9,'short_name':'Ліс'})
