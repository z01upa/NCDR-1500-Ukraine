from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import struct
import sys
from unittest import TestCase

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT/"release")]
from address_joint.verify import blocks
from address_factory.workflow import reassemble, _pack
from test_address_structure_gate import data, pins


def inputs():
    staged, final_pins, joint, review = data()
    raw = bytearray(next(blocks(staged['MP0'])))
    a, b = (struct.unpack_from('<H', raw, o)[0] for o in (32, 36))
    del raw[a:b]
    struct.pack_into('<H', raw, 34, 0)
    for o in (36, 40):
        struct.pack_into('<H', raw, o, struct.unpack_from('<H', raw, o)[0]-(b-a))
    box = struct.unpack_from('<4i', staged['MP0'], 114)
    base = {**staged, 'MP0': _pack((box,), (raw,))}
    logical = {k:joint[k] for k in ('TYP','IOF','IL')}
    donor = {k:joint[k] for k in ('MP0','RD','IOF')}
    return dict(base=base, logical=logical, donor=donor,
                base_mp0_pin=pins(base)['MP0'], donor_pins=pins(donor),
                final_profile_pins=final_pins, joint_review=review), staged


class AddressFactory(TestCase):
    def test_reassembly_is_deterministic_and_never_native(self):
        params, expected = inputs()
        first, second = reassemble(**params), reassemble(**deepcopy(params))
        self.assertEqual(first, second)
        self.assertEqual(first[0], expected)
        self.assertEqual(first[2]['s8_restored_rows'], 1)
        for key in ('s8_house_semantics_verified','implicit_list_expansion_verified',
                    'native_accepted','city_complete','full_compile_verified'):
            self.assertIs(first[2][key], False)

    def test_rehashing_wrong_rd_or_iof_does_not_allow_relocation(self):
        for key in ('RD','IOF'):
            arg, _ = inputs()
            arg['donor'][key] += b'other revision'
            arg['donor_pins'] = pins(arg['donor'])
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'domains differ'):
                reassemble(**arg)

    def test_rehashing_wrong_base_rd_index_detected_by_final_pins(self):
        arg, _ = inputs()
        arg['base']['RT'] += b'other revision'
        with self.assertRaisesRegex(ValueError, 'independent pins'):
            reassemble(**arg)

    def test_wrong_physical_key_in_review_is_not_fixed_by_assembly(self):
        arg, _ = inputs()
        arg['joint_review']['il'][0] = (0,1,1)
        with self.assertRaisesRegex(ValueError, 'reviewed identity'):
            reassemble(**arg)

    def test_no_unreviewed_extra_evidence_fields(self):
        arg, _ = inputs()
        arg['joint_review']['native_accepted'] = True
        with self.assertRaisesRegex(ValueError, 'review fields'):
            reassemble(**arg)

    def test_compose_reads_pair_against_same_revision(self):
        from address_factory.workflow import compile_reviewed
        from unittest.mock import Mock
        args, expected = inputs()
        logical = args.pop('logical')
        builder = Mock(return_value=logical)
        result = compile_reviewed(**args, build_pair=builder)
        builder.assert_called_once_with(args['base']['MP0'],args['base']['RD'])
        self.assertEqual(result[0],expected)
        builder.return_value = dict(logical, IL=logical['IL']+b'\0')
        with self.assertRaises(ValueError):
            compile_reviewed(**args,build_pair=builder)
