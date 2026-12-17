from hashlib import sha256
from struct import pack_into
from types import SimpleNamespace
import unittest
from cty_binding import verify_binding

class Test(unittest.TestCase):
    def test_explicit_claim_is_checked_even_for_homonyms(self):
        b=bytearray(94+2*178)
        b[:8]=b'SIEMENS\0'
        pack_into('<HII',b,84,3,2,len(b))
        for i in range(2):
            o=94+i*178
            b[o]=i
            b[o+34:o+42]=b'LAB TOWN'
        pin=sha256(b).hexdigest()
        row=SimpleNamespace(city_key=0,city=b'LAB TOWN')
        claim=(0,sha256(b[94:272]).hexdigest(),'exact')
        def go(cty=b, p=pin, candidate=pin, poi=row, claims=[claim]):
            return verify_binding(cty,pinned_cty_sha256=p,candidate_cty_sha256=candidate,
                                  rows=[poi],claims=claims)
        self.assertEqual(go()['primary_rows'],1)
        changed=bytearray(b); changed[-1]^=1
        for kwargs in ({'candidate':'0'*64},{'cty':changed},{'claims':[]},
                       {'poi':SimpleNamespace(city_key=1,city=row.city)},
                       {'poi':SimpleNamespace(city_key=1,city=row.city),'claims':[(1,claim[1],claim[2])]},
                       {'poi':SimpleNamespace(city_key=0,city=b'UNRELATED')},
                       {'claims':[(0,claim[1],'inferred')]}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                go(**kwargs)
