import copy,json,unittest
from pathlib import Path
from check import guard
class Gates(unittest.TestCase):
    def test_each_false_promotion_is_rejected(self):
        original=json.loads(Path('RESOURCE-MATRIX.json').read_text())
        guard(original)
        for k,field,value in [(None,'release','GO'),('CT','old_strict',True),
          ('IL','new_structural',True),('PDX','staging_replay','verified'),
          ('MP0','full_compile_verified',True),('RD','s8_iof_il_link_verified',True),
          ('FEA','native_accepted',True)]:
            m=copy.deepcopy(original)
            (m['resources'][k] if k else m)[field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):guard(m)
