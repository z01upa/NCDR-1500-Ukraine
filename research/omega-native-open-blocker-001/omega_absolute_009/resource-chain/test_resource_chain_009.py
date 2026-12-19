import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import resource_chain_009 as c


class ResourceChain(unittest.TestCase):
    def setUp(self):
        self.one=(17,8,1,123,456)
        self.two=(18,9,0,345,678)
        self.none=(19,10,7,999,1234)
        self.rows={
            self.one:{"copies":[[1,2,50,11,0]]},
            self.two:{"copies":[[2,3,35,789,1],[4,10,35,789,1]]},
            self.none:{"copies":[[7,8,136,None,None]]},
        }

    def test_checked_unique_copy_to_exact_four_bytes(self):
        self.assertEqual(c.physical_query(self.rows,self.one,c.GRAPH,city=0),bytes.fromhex("00001002"))
        self.assertEqual(c.physical_query(self.rows,self.one,c.GRAPH,[1,2]),bytes.fromhex("00001002"))

    def test_requires_physical_disambiguation(self):
        with self.assertRaisesRegex(ValueError,"explicit"):
            c.physical_query(self.rows,self.two,c.GRAPH)
        self.assertEqual(c.physical_query(self.rows,self.two,c.GRAPH,[2,3]),bytes.fromhex("00002003"))
        self.assertEqual(c.physical_query(self.rows,self.two,c.GRAPH,[4,10]),bytes.fromhex("0000400a"))

    def test_same_numeric_physical_key_from_another_build_rejected(self):
        for graph in (c.STALE,"0"*64,None):
            with self.assertRaisesRegex(ValueError,"different MP0"):
                c.physical_query(self.rows,self.one,graph,[1,2])

    def test_unpaired_source_address_namespace_is_rejected(self):
        for bad in (1,True,"0"):
            with self.assertRaisesRegex(ValueError,"city does not match"):
                c.physical_query(self.rows,self.one,c.GRAPH,city=bad)

    def test_way_version_and_order_required(self):
        for ids in ((17,7,1,123,456),(17,8,1,456,123),(17,8,True,123,456)):
            with self.assertRaisesRegex(ValueError,"ordered source"):
                c.physical_query(self.rows,ids,c.GRAPH)

    def test_other_source_slot_and_no_membership(self):
        with self.assertRaisesRegex(ValueError,"not this source"):
            c.physical_query(self.rows,self.one,c.GRAPH,[2,3])
        with self.assertRaisesRegex(ValueError,"no source-proved"):
            c.physical_query(self.rows,self.none,c.GRAPH,[7,8])

    def test_wire_key_does_not_wrap_over_s5_width(self):
        self.rows[self.one]["copies"]=[[1,4096,50,11,0]]
        with self.assertRaisesRegex(ValueError,"not a BE32"):
            c.physical_query(self.rows,self.one,c.GRAPH)

    def test_private_index_shards_canonic_and_bounded(self):
        shards=[]; physical={}
        values=[c.canon({"field":"typed","a":0})+b"\n",c.canon({"x":4})+b"\n"]
        expected=b"".join(values)
        c.flush(values,shards,physical)
        self.assertEqual(values,[])
        self.assertEqual(len(shards),1)
        page=shards[0]
        self.assertTrue(page["path"].endswith(".NON_DRIVABLE.jsonl"))
        self.assertEqual(physical[page["path"]],expected)
        self.assertEqual((page["rows"],page["sha256"]),(2,c.h(expected)))

    def test_failed_full_pdx_promotion_hidden_file_and_symlink(self):
        with TemporaryDirectory() as td:
            p=Path(td)/"S.NON_DRIVABLE"
            p.mkdir()
            (p/"held").mkdir()
            one=p/"held/MP0.NON_DRIVABLE.lab"
            one.write_bytes(b"only demo")
            self.assertEqual(len(c.exact_read(p,{"held/"+one.name})[0]),1)
            hidden=p/"held/PDX.NON_DRIVABLE.lab"
            hidden.write_bytes(b"would be an unverified promotion")
            with self.assertRaisesRegex(ValueError,"unexpected"):
                c.exact_read(p,{"held/"+one.name})
            hidden.unlink()
            one.unlink()
            one.symlink_to("nonexistent")
            with self.assertRaisesRegex(ValueError,"non-regular"):
                c.exact_read(p,{"held/"+one.name})

    def test_detached_proof_cannot_claim_a_role_as_live(self):
        with self.assertRaisesRegex(ValueError,"separated PDX"):
            c.ledger_roles(
                {"RD":b"rd","CTY":b"cty"},
                {"city_ordinals_checked":2},
                {"held_mp0_sha256":c.GRAPH,"source_osm_sha256":c.SOURCE,
                 "cty_physical_sha256":c.h(b"cty"),"rd_logical_sha256":c.h(b"rd"),"full_pdx":True}
            )

    def test_noncanonical_duplicate_json_rejected(self):
        with self.assertRaisesRegex(ValueError,"duplicate JSON"):
            c.obj(b'{"schema":"ok","schema":"bad"}')

    def test_withhold_new_selectors_and_full_resource(self):
        file_roles=c.ledger_roles(
            {"RD":b"rd","CTY":b"cty"}, {"city_ordinals_checked":2},
            {"held_mp0_sha256":c.GRAPH,"source_osm_sha256":c.SOURCE,
             "cty_physical_sha256":c.h(b"cty"),"rd_logical_sha256":c.h(b"rd"),"full_pdx":False}
        )
        self.assertEqual(set(file_roles),set(c.ROLES))
        self.assertEqual(file_roles["PDX"]["state"],"partial_evidence_only")
        self.assertIsNone(file_roles["PDX"]["artifact"])
        self.assertTrue(all(not x["native_accepted"] for x in file_roles.values()))
