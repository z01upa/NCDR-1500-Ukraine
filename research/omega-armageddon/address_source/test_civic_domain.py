from hashlib import sha256
from io import BytesIO
import json
import unittest
from civic_domain import audit, canonical_rows


class CivicDomainTest(unittest.TestCase):
    def setUp(self):
        self.source = b"""<osm><node id="1" version="1"><tag k="addr:street" v="First"/><tag k="addr:housenumber" v="007"/></node>
        <node id="2" version="1"><tag k="addr:street" v="Second"/><tag k="addr:housenumber" v="2"/></node>
        <node id="3" version="1"><tag k="addr:street" v="Third"/><tag k="addr:housenumber" v="3"/></node>
        <node id="4" version="1"><tag k="addr:street" v="First"/><tag k="addr:housenumber" v="007"/></node>
        <node id="5" version="1"><tag k="addr:housenumber" v="7"/></node>
        <node id="6" version="1"><tag k="addr:street" v="First"/><tag k="addr:street" v="Second"/><tag k="addr:housenumber" v="9"/></node>
        <way id="100"><tag k="name" v=" FIRST "/></way><way id="101"><tag k="name" v="Second"/></way></osm>"""
        self.rows = [[0, [[100, 0], [101, 0]]], [1, [[101, 1]]]]
        self.pins = dict(source=sha256(self.source).hexdigest(), mp0='a'*64, rd='b'*64)
        self.base = dict(prior_street_claims=3, rd_street_ordinals=2)

    def package(self, changes=None):
        s = {k + '_sha256': v for k,v in self.pins.items() if k != 'ledger'}
        s.update(self.base, private_rows_sha256=sha256(canonical_rows(self.rows)).hexdigest())
        s.update(changes or {})
        data = json.dumps(dict(summary=s, rows=self.rows)).encode()
        return data, dict(self.pins, ledger=sha256(data).hexdigest())

    def test_exact_names_redacted(self):
        blob, pins = self.package()
        r = audit(BytesIO(self.source), blob, pins)
        self.assertEqual(r['coverage'], dict(claim_objects_exact_rd_one=2, claim_groups_exact_rd_one=1,
            claim_objects_exact_rd_multiple=1, claim_groups_exact_rd_multiple=1,
            claim_objects_exact_rd_none=1, claim_groups_exact_rd_none=1,
            objects_without_tagged_city=4, groups_with_multiple_source_objects=1))
        self.assertEqual(r['exclusion_counts'], dict(no_explicit_street=1, duplicate_tag=1))
        self.assertFalse(r['s8_emitted'])
        self.assertNotIn('007', json.dumps(r))
        self.assertNotIn('First', json.dumps(r))

    def test_mutations(self):
        blob, pins = self.package()
        cases = [(self.source+b'\n', blob, pins),
                 (self.source, blob+b'\n', pins),
                 (self.source, *self.package({'mp0_sha256':'c'*64})),
                 (self.source, *self.package({'private_rows_sha256':'d'*64}))]
        for source, ledger, pin in cases:
            with self.subTest(pin=pin, source=len(source)), self.assertRaises(ValueError):
                audit(BytesIO(source),ledger,pin)
        self.rows[1][1][0][0] = 900
        with self.assertRaisesRegex(ValueError,'absent'):
            audit(BytesIO(self.source),*self.package())


if __name__ == '__main__':
    unittest.main()
