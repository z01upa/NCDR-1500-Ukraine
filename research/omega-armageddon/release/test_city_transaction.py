from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from city_transaction import POLICY, PDX, PINS, FEA, GRAPH, CTY, RECEIPT, bindings, check_city_label, check_pois, verify


def sample():
    cross=dict(schema="mp0-physical-crosswalk-v1",source_sha256=PINS["source"],mp0_sha256=PINS["mp0"],
               release="NO_GO",address_inference=False,logical_edges=8,physical_s5=9)
    fea=dict(keyed_road_paths=8,level_records=[8,6,4,2],scale_policy_sha256=POLICY,nonroad_records_emitted=0,fea_sha256="fea",source_sha256=PINS["source"],
             mp0_sha256=PINS["mp0"],native_accepted=False,all_geographic_roads=False,
             display_or_scale_policy_confirmed=False)
    metric=dict(physical_copies=9,source_edges=8,release="NO_GO",native_serialized=False,
                native_units_verified=False,inputs=dict(source=PINS["source"],mp0=PINS["mp0"],crosswalk="ledger"))
    return [PINS,cross,fea,"fea",metric,"ledger"]


class Transaction(TestCase):
    def test_exact_scopes_only(self):
        bindings(*sample())

    def test_fea_cannot_be_moved_to_legacy_graph(self):
        args=sample()
        args[2]["mp0_sha256"]="947b"
        with self.assertRaisesRegex(ValueError,"detached graph"):
            bindings(*args)

    def test_same_count_different_metric_crosswalk_is_rejected(self):
        args=sample()
        args[4]["inputs"]["crosswalk"]="different ledger"
        with self.assertRaisesRegex(ValueError,"exact physical S5"):
            bindings(*args)

    def test_native_claim_is_rejected(self):
        for i,field in ((1,"address_inference"),(2,"native_accepted"),(4,"native_units_verified")):
            args=sample()
            args[i][field]=True
            with self.subTest(field=field), self.assertRaises(ValueError):
                bindings(*args)

    def test_legacy_cty_or_any_address_file_fails_closed(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            for file in (FEA,GRAPH,CTY,PDX,RECEIPT):
                (root/file).write_bytes(b"test")
            for name in ("Address.NON_DRIVABLE.ctylab","IOF", "IL", "Zone.cfg"):
                extra=root/name
                extra.write_bytes(b"other revision")
                with self.subTest(name=name), patch("city_transaction.build") as builder:
                    with self.assertRaisesRegex(ValueError,"unexpected component"):
                        verify(root,root,root,root,root)
                    builder.assert_not_called()
                extra.unlink()

    def test_cty_same_city_wrong_revision_is_rejected(self):
        import hashlib
        import struct
        raw=bytearray(272)
        raw[:8]=b'SIEMENS\0'
        struct.pack_into('<HII',raw,84,3,1,len(raw))
        raw[128:135]=b'KHARKIV'
        proof=dict(cty_sha256=hashlib.sha256(raw).hexdigest(),
                   cty_record_sha256=hashlib.sha256(raw[94:]).hexdigest(),
                   cty_ordinal=0,label='KHARKIV',source_sha256=PINS['source'],
                   boundary_sha256=PINS['boundary'],mp0_sha256=PINS['mp0'],
                   graph_receipt_sha256=PINS['graph_receipt'],
                   release='NO_GO',native_accepted=False,city_search_accepted=False)
        self.assertEqual(check_city_label(PINS,proof,raw),proof['cty_sha256'])
        with self.assertRaisesRegex(ValueError,'exact detached graph'):
            check_city_label(PINS,dict(proof,mp0_sha256='947b'),raw)
        changed=bytearray(raw); changed[200]=1
        with self.assertRaisesRegex(ValueError,'exact detached graph'):
            check_city_label(PINS,proof,changed)

    def test_same_label_different_poi_cty_is_rejected(self):
        from hashlib import sha256
        raw=b'authored fixture'
        proof=dict(counts=dict(admitted=2),groups={'8231':2},primary_rows=2,secondary_rows=2,
                   source_sha256=PINS['source'],boundary_sha256=PINS['boundary'],cty_sha256='fresh',
                   pdx_sha256=sha256(raw).hexdigest(),secondary_policy='ALL_PRIMARY_LAB_CONTROL',
                   native_accepted=False,release='NO_GO')
        self.assertEqual(check_pois(PINS,proof,raw,'fresh'),proof['pdx_sha256'])
        with self.assertRaisesRegex(ValueError,'edition'):
            check_pois(PINS,proof,raw,'legacy')
        with self.assertRaises(ValueError):
            check_pois(PINS,dict(proof,secondary_rows=1),raw,'fresh')
        with self.assertRaises(ValueError):
            check_pois(PINS,proof,raw+b'0','fresh')
