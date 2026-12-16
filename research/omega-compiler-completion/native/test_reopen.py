"""Parser-only controls. Input has no actual device provenance."""
import json
import unittest
from test_drawn_capture import test_data as fixture
from reopen import review


def compare(rows, total=2):
    doc, _, menu, frames = fixture()
    raw = b''
    for i, entry in enumerate(menu):
        row = entry['source_event']
        row.update(total_count=total if i else 2)
        if i:
            row.update(visible_rows=rows, visible_count=len(rows))
        doc['events'][4+i*6]['offset'] = len(raw)
        raw += json.dumps(row).encode() + b'\n'
    return review(doc, raw, menu, frames)


class Reopen(unittest.TestCase):
    def test_partial_changed_window(self):
        r = compare(['MARKT'])
        self.assertFalse(r['complete_list_comparison'])
        self.assertFalse(r['visible_rows_match'])

    def test_identical_partial(self):
        self.assertFalse(review(*fixture())['complete_list_comparison'])

    def test_no_promotion(self):
        r = compare(['MARKT','OTHER'])
        self.assertTrue(r['complete_list_comparison'])
        self.assertFalse(r['native_accepted'])
        self.assertEqual(r['status'], 'NO_GO')

    def test_changed_total(self):
        with self.assertRaisesRegex(ValueError, 'declared total'):
            compare(['MARKT','OTHER'], 3)

    def test_full_drift(self):
        for rows in (['OTHER','MARKT'], ['MARKT','DIFFERENT']):
            with self.assertRaisesRegex(ValueError, 'changed full list'):
                compare(rows)

    def test_string_instead_of_list(self):
        with self.assertRaises(ValueError):
            compare('MARKT')
