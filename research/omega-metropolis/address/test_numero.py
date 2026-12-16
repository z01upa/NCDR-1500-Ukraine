"""Orthographic numero controls, not a source alias or native search proof."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(sys.argv.pop(1))/'evidence/omega-atlas/factory'))
from atlas_region import label

class NumeroTests(unittest.TestCase):
    def test_preserves_number_and_token(self):
        for name in ('вулиця Дача №55','вулиця Дача № 55','вулиця Дача №   55'):
            self.assertEqual(label(name),'DACHA NO 55')
        self.assertEqual(label('вулиця Дача № 0055'),'DACHA NO 0055')
    def test_invalid_forms_not_silently_removed(self):
        for name in ('Дача№55','Дача №','Дача №А','Дача №55А','Дача №55/2'):
            with self.assertRaises(ValueError):label(name)
        with self.assertRaises(ValueError):label('DACHA №55','ascii')
        with self.assertRaises(ValueError):label('Дача №55','uk',False)
    def test_already_supported(self):
        self.assertEqual(label('Європейська вулиця'),'YEVROPEISKA')
        self.assertEqual(label('Дача'),'DACHA')

if __name__=='__main__':
    unittest.main()
