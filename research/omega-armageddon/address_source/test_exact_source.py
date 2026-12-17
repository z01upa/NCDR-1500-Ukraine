import hashlib
import io
import unittest
from exact_source import find


def doc(rows):
    return ('<osm>' + rows + '</osm>').encode()


def way(i, house, city='', version='version="5"'):
    return f'<way id="{i}" {version}><tag k="addr:street" v="Космічна"/><tag k="addr:housenumber" v="{house}"/>{city}</way>'


def check(data, pin=None):
    return find(io.BytesIO(data), pin or hashlib.sha256(data).hexdigest(), 'космічна', '23', 'Харків')


class Exact(unittest.TestCase):
    def test_exact_not_alias(self):
        r = check(doc(way(1, '23') + way(2, '23А') + way(3, '23;25') + way(4, '023')))
        self.assertEqual([x['id'] for x in r['exact_claims']], [1])
        self.assertEqual(r['exact_claims'][0]['city_evidence'], 'not-verified')
        self.assertFalse(r['automotive_access_confirmed'])

    def test_wrong_or_missing_metadata_and_ambiguity(self):
        city = '<tag k="addr:city" v="Харків"/>'
        r = check(doc(way(1, '23', city) + way(2, '23') + way(3, '23', city.replace('Харків', 'Київ')) + way(4, '23', version='') + way(5, '23', city+city)))
        self.assertTrue(r['ambiguous'])
        self.assertEqual([x['reason'] for x in r['excluded']], ['conflicting-tagged-city', 'missing-stable-source-revision', 'duplicate-address-tag'])

    def test_wrong_digest_and_duplicate_id(self):
        with self.assertRaisesRegex(ValueError, 'digest'):
            check(doc(way(1,'23')), '0'*64)
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            check(doc(way(1,'23')*2))
