import json, os, tempfile, unittest
from pathlib import Path
from gap_matrix import build
class GapTests(unittest.TestCase):
    def setUp(self):
        self.original=Path(os.environ['OMEGA_BASELINE_ACCEPTANCE'])
    def test_count_and_coverage(self):
        matrix=build(self.original)
        self.assertEqual((matrix['gate_pins'],matrix['pinned_lab_resources'],
                          matrix['pinned_nonresource_receipts'],matrix['native_accepted']), (6,3,3,0))
        ruled={k for k,r in matrix['missing'].items() if r['native_acceptance']=='NOT_EXECUTED'}
        self.assertEqual(ruled,set(json.loads(self.original.read_text())['receipt']['missing']))
    def test_forged_accepted_count_rejected(self):
        report=json.loads(self.original.read_text())
        report['receipt']['native_accepted']=12
        report['receipt']['release_allowed']=True
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'altered.json'
            f.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError,'invalid baseline'):
                build(f)
