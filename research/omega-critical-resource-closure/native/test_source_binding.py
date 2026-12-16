"""Parser tests only. No Siemens or original material needed."""
import hashlib
import json
import unittest
from source_binding import bind


def data(change=None):
    events, raw = [], b''
    for s in ('cold', 'reopen'):
        for key, extra in (
            ('open', dict(open_mode=s)),
            ('read', dict(resource='MP0', bytes_read=8, mp0_sha256='sample')),
            ('register', dict(identity='example')),
            ('version', dict(identity='example', value='test', source='registered_provider', provider_status=0)),
            ('address', dict(match='test', source='stock_menu')),
            ('close', {}),
        ):
            row = dict(event=key, session=s, provider='fixture', success=True, **extra)
            events.append(dict(row, offset=len(raw)))
            if key == 'address':
                row.update(event='menu_drawn', selection=row.pop('match'))
            encoded = json.dumps(row).encode()
            if change:
                encoded = change(len(events)-1, encoded)
            raw += encoded + b'\n'
    return dict(events=events, recording_sha256=hashlib.sha256(raw).hexdigest()), raw


class Binding(unittest.TestCase):
    def test_no_promotion(self):
        self.assertFalse(bind(*data())['native_accepted'])

    def test_all_lines_even_with_updated_digest(self):
        for pos in range(12):
            with self.subTest(position=pos), self.assertRaisesRegex(ValueError, 'provider differs'):
                bind(*data(lambda i, b: b.replace(b'fixture', b'altered') if i == pos else b))

    def test_edited_receipt(self):
        for i, key, value in [(1,'bytes_read',9),(2,'identity','other'),(3,'value','other'),
                              (9,'provider_status',False),(11,'success',1)]:
            doc, raw = data()
            doc['events'][i][key] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                bind(doc, raw)

    def test_duplicate_json(self):
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            bind(*data(lambda i,b: b'{"success": false, '+b[1:] if i == 3 else b))
