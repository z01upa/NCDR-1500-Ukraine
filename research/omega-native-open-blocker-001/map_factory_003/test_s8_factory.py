"""Independent host checks for the detached MF003 S8 compiler."""
import copy
from dataclasses import replace
import struct
import unittest

from s8_factory import Graph, PhysicalBinding, PINS, SCHEMA, compile_checked, position_words


class GateTests(unittest.TestCase):
    def setUp(self):
        carrier=bytes.fromhex("02000009000000")
        self.bound=PhysicalBinding(1,2,9,1,(76,0,6,8),1,60,carrier)
        self.graph=Graph({(1,2):self.bound},(46,65000),{"synthetic_test":True})
        self.road=("way",76)
        self.house=("node",100)
        self.facts={self.road:(2,{"highway":"residential","name":"Synthetic Willows"},(6,8)),
                    self.house:(5,{"addr:housenumber":"101","addr:street":"synthetic willows"},())}
        self.singleton={
            "s5":[1,2],"city":1,"rd":9,"source_way_occurrence":[76,0,6,8],"stored_s5_direction":[6,8],
            "logical_slot":1,"parity":1,"start":101,"end":101,"reviewed_side_sha256":"f"*64,
            "houses":[{"number":101,"entity":["node",100],"version":5,"projected_offset_word":30,
                      "address_review_sha256":"e"*64,"approach_review_sha256":"d"*64}],
        }

    def compile(self, records=None, **changes):
        rows=[self.singleton] if records is None else records
        env={"schema":SCHEMA,"pins":PINS,"records":rows}|changes
        return compile_checked(self.graph,env,read_facts=lambda wanted:{k:self.facts[k] for k in wanted})

    def test_detached_singleton_wire_and_midpoint(self):
        result=self.compile()
        self.assertFalse(result["installable"])
        self.assertFalse(result["native_accepted"])
        self.assertEqual(result["release"],"NO_GO")
        self.assertEqual(result["s8_rows_detached"],1)
        self.assertEqual(result["rows"][0]["row_hex"],"020000090000000d006400")
        self.assertEqual(self.compile(),result)

    def test_empty_evidence_is_not_acceptance(self):
        result=self.compile([])
        self.assertEqual(result["rows"],[])
        self.assertEqual(result["exact_queries_in_plan"],0)
        self.assertFalse(result["native_accepted"])

    def test_supplied_number_does_not_choose_an_arbitrary_offset(self):
        self.singleton["houses"][0]["projected_offset_word"]=29
        with self.assertRaisesRegex(ValueError,"quantized position"):
            self.compile()

    def test_exact_graph_binding_and_known_prefix(self):
        with self.assertRaisesRegex(ValueError,"mixed evidence"):
            self.compile(pins=PINS|{"mp0":"a"*64})
        for field,val in (("s5",[1,3]),("rd",10),("city",0),("source_way_occurrence",[76,0,8,6]),("stored_s5_direction",[8,6])):
            row=self.singleton|{field:val}
            with self.assertRaises(ValueError,msg=field):
                self.compile([row])

    def test_no_double_active_key_appended_to_s7(self):
        self.graph=replace(self.graph,named={(1,2):self.bound, (1,3):
            replace(self.bound,edge=3,s7=bytes.fromhex("03000009000000"))})
        with self.assertRaisesRegex(ValueError,"duplicate numeric key"):
            self.compile([self.singleton,self.singleton|{"logical_slot":0}])
        with self.assertRaises(ValueError):
            self.compile([self.singleton|{"logical_slot":2}])

    def test_proven_even_descending_range_readback(self):
        self.facts[self.house][1]["addr:housenumber"]="104"
        self.facts["node",101]=5,{"addr:housenumber":"102","addr:street":"synthetic willows"},()
        expected=[
            self.singleton["houses"][0]|{"number":104,"projected_offset_word":0},
            self.singleton["houses"][0]|{"number":102,"entity":["node",101],"projected_offset_word":60},
        ]
        rec=self.singleton|{"logical_slot":0,"parity":0,"start":104,"end":102,"houses":expected}
        result=self.compile([rec])
        raw=bytes.fromhex(result["rows"][0]["row_hex"])
        # Independent bit split, sign extension and oriented endpoint comparison.
        e,t,r,c,u,v=struct.unpack("<HBIBBH",raw)
        self.assertEqual((e,t,r),(2,0,9))
        self.assertEqual((c>>2&3,c&3),(0,3))
        base=(c>>4&3)*65536+v
        delta=u+(c>>6)*256
        delta=(delta+512)%1024-512
        rounded=base+(base%2)
        self.assertEqual((rounded,rounded+delta),(104,102))
        self.assertEqual(result["exact_queries_in_plan"],2)
        with self.assertRaisesRegex(ValueError,"intermediate"):
            self.compile([rec|{"houses":expected[:1]}])

    def test_source_digits_only_exact_street_and_entity_version(self):
        for tags,version in (({"addr:housenumber":"101a","addr:street":"synthetic willows"},5),
            ({"addr:housenumber":"0101","addr:street":"synthetic willows"},5),
            ({"addr:housenumber":"101","addr:street":"similar willows"},5),
            ({"addr:housenumber":"101","addr:street":"synthetic willows"},4)):
            with self.subTest(tags=tags,version=version):
                self.facts[self.house]=version,tags,()
                with self.assertRaises(ValueError):
                    self.compile()

    def test_exact_same_rd_competition_rejected(self):
        other=replace(self.bound,edge=3,s7=bytes.fromhex("03000009000000"))
        self.graph=replace(self.graph,named={(1,2):self.bound,(1,3):other})
        with self.assertRaisesRegex(ValueError,"exact query competition"):
            self.compile([self.singleton,self.singleton|{"s5":[1,3]}])

    def test_short_and_reciprocal_records_fail_closed(self):
        for change, why in (({"copies":2},"reciprocal"), ({"s5_length":2},"short")):
            self.graph=replace(self.graph,named={(1,2):replace(self.bound,**change)})
            with self.assertRaisesRegex(ValueError,why):
                self.compile()

    def test_reserved_logical_space(self):
        self.graph=replace(self.graph,raw_page_size=(46,65524))
        self.assertEqual(self.compile()["s8_rows_detached"],1)
        self.graph=replace(self.graph,raw_page_size=(46,65525))
        with self.assertRaisesRegex(ValueError,"logical parcel"):
            self.compile()

    def test_source_and_approach_reviews_not_interchangeable(self):
        claims=self.singleton["houses"][0]
        claims["approach_review_sha256"]=claims["address_review_sha256"]
        with self.assertRaisesRegex(ValueError,"distinct"):
            self.compile()

    def test_position_boundary_and_zero_delta(self):
        expected=[(1,0),(4,30),(7,60)]
        self.assertEqual([position_words(q,90,94,60) for q in [90,92,94]],expected)
        self.assertEqual([position_words(q,94,90,60) for q in [94,92,90]],expected)
        self.assertEqual(position_words(90,90,90,61),(4,30))
        with self.assertRaises(ValueError):
            position_words(89,90,90,61)

    def test_strict_integer_types(self):
        for field, value in (("logical_slot",True),("city",True),("start",101.0),("parity",False)):
            with self.assertRaises(ValueError,msg=field):
                self.compile([self.singleton|{field:value}])


if __name__=="__main__":
    unittest.main()
