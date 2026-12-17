from hashlib import sha256
from pathlib import Path
from struct import pack
import sys
from unittest import TestCase

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'address_joint'))
from test_verify import fixture
from address_structure_gate import PROFILE, gate


def pins(inputs):
    return {k: sha256(v).hexdigest() for k, v in inputs.items()}


def data():
    joint = fixture()
    for name, kind, count in [('IOF', 21, 3), ('IL', 20, 2)]:
        body = joint[name][94:]
        joint[name] = joint['RD'][:84] + pack('<HII', kind, count, len(body)) + body
    staged = {name: ('fixture:' + name).encode() for name in PROFILE}
    staged.update(MP0=joint['MP0'], RD=joint['RD'])
    review = dict(pins=pins(joint), s8=[(0, 0, 0, 65536)], il=[(0, 1, 0), (0, 2, 3)])
    return staged, pins(staged), joint, review


class Gate(TestCase):
    def test_positive_structural_not_release(self):
        proof = gate(*data())
        self.assertEqual(proof['joint_check']['s8_rows'], 1)
        self.assertEqual(proof['joint_check']['il_rows'], 2)
        self.assertEqual(proof['release'], 'NO_GO')
        self.assertFalse(proof['full_compile_verified'])
        self.assertFalse(proof['native_accepted'])

    def test_rehash_joint_does_not_allow_substitution(self):
        for name in ('MP0', 'RD'):
            staged, expected, joint, review = data()
            joint[name] += b'other edition'
            review['pins'] = pins(joint)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'staged revision'):
                gate(staged, expected, joint, review)

    def test_every_staged_index_is_checked(self):
        for name in PROFILE:
            staged, expected, joint, review = data()
            staged[name] += b'other edition'
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'independent pins'):
                gate(staged, expected, joint, review)

    def test_no_caller_native_claims(self):
        staged, expected, joint, review = data()
        review['native_accepted'] = True
        with self.assertRaisesRegex(ValueError, 'review fields'):
            gate(staged, expected, joint, review)

    def test_empty_s8_cannot_integrate_even_when_independently_pinned(self):
        from struct import pack_into, unpack_from
        from address_joint.verify import blocks
        from tools.ncdr231_link.NATIVE_INTERPARCEL_LINKER import container

        staged, expected, joint, review = data()
        raw = bytearray(next(blocks(joint['MP0'])))
        start = unpack_from('<H', raw, 32)[0]
        length = unpack_from('<H', raw, 36)[0] - start
        del raw[start:start + length]
        pack_into('<H', raw, 34, 0)
        for i in (9, 10):
            pack_into('<H', raw, 4*i, unpack_from('<H', raw, 4*i)[0] - length)
        joint['MP0'] = staged['MP0'] = container({'lab-0':((10, 10, 20, 20), raw)})[0]
        review['pins'] = pins(joint)
        review['s8'] = []
        with self.assertRaisesRegex(ValueError, 'empty address evidence'):
            gate(staged, pins(staged), joint, review)
