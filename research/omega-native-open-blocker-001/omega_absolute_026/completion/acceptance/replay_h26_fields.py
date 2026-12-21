"""Run O26 format controls against exact HISTORICAL H26, not dated Kharkiv."""
import os
from pathlib import Path
import sys
import unittest

BASE = Path(os.environ['OMEGA026_BASE'])
ROOT = BASE / 'research/omega-native-open-blocker-001/omega_absolute_026/geometry'
sys.path.insert(0,str(ROOT))
import test_native_fields_026 as original
import native_fields_026 as fields

class HistoricalH26(original.Fields):
    def test_anchor_and_ranges(self):
        self.assertEqual("328b7370fed3a72b881ce81b99c2b1d6b0c9c966bd3e91a843f1f404dd80cdb2",fields.hashfile(self.db))
        self.assertEqual("h26",self.out["profile"])
        self.assertEqual((19,18,10,9),tuple(self.out[k] for k in ("points","edge_fields","closed_s4","withheld_s4")))
        self.assertEqual(144,(self.copy/"S5.fields").stat().st_size)
        self.assertFalse(self.out["mp0"])
        self.assertEqual(self.out,fields.verify(self.db,self.copy))

if __name__ == '__main__':
    unittest.main(verbosity=2)
