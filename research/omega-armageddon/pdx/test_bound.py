from hashlib import sha256
from struct import pack_into
from unittest import TestCase
from bound import compile_bound, verify_bound
from test_compile import source


class Bound(TestCase):
    def test_profile_and_secondary_recheck(self):
        cty=bytearray(272)
        cty[:8]=b'SIEMENS\0'
        pack_into('<HII',cty,84,3,1,272)
        cty[128:131]=b'LAB'
        pin=sha256(cty).hexdigest()
        args=list(source(10));args[4]=[1]
        claims=[(0,sha256(cty[94:]).hexdigest(),'exact')]*10
        knobs=dict(cty_pin=pin,cty_candidate=pin,claims=claims)
        a=compile_bound(args,cty,**knobs)
        self.assertEqual(a,compile_bound(args,cty,**knobs))
        self.assertFalse(a[1]['native_accepted'])
        with self.assertRaises(ValueError):
            verify_bound(a[0],[*args[:4],[2]],cty,**knobs)
        with self.assertRaises(ValueError):
            compile_bound(args,cty,profile='947b-lab',**knobs)
        changed=bytearray(cty);changed[-1]^=1
        repin=sha256(changed).hexdigest()
        with self.assertRaisesRegex(ValueError,'record'):
            compile_bound(args,changed,**dict(knobs,cty_pin=repin,cty_candidate=repin))
