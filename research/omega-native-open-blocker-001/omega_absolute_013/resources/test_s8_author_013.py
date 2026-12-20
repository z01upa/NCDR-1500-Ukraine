"""Unit controls; the standalone CLI runs the unmodified stock differential."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

import s8_author_013 as s


class AuthorFixture(unittest.TestCase):
    def setUp(self):
        self.f=s.load_fixture()
        self.layout=s.load_layout(Path(__file__).resolve().parents[4])

    def prepared(self):
        return s.prepare(self.f)

    def test_metric_and_typed_orientation(self):
        xy,roads,_,_=self.prepared()
        self.assertEqual([r[2] for r in roads],[438]*3)
        self.assertEqual([r[5] for r in roads],[True,False,True])
        self.assertGreater(xy[roads[1][0]][0],xy[roads[1][1]][0])

    def test_owner_not_literal_identity(self):
        _,_,_,sites=self.prepared()
        self.assertEqual(self.f["rd"][0][1],self.f["rd"][1][1])
        k=[(u["owner"],u["edge"]) for u in sites if u["number"]==100]
        self.assertEqual(k,[(0,0),(1,2)])

    def test_opposite_deltas_in_different_s8_rows(self):
        xy,ranges,ss,_=self.prepared()
        repo=Path(__file__).resolve().parents[4]
        b=s.provider_page(xy,ranges)
        c=s.encode(self.layout,self.layout.helper(repo,"numeric"),b,ranges,ss)
        o,d=self.layout.Parcel.read(b),self.layout.Parcel.read(c)
        self.assertEqual(o.idx[8][1],0)
        self.assertEqual(d.idx[8][1],5)
        rs=d.records(8)
        self.assertEqual(self.layout.semantic(rs[0]),((0,100,112),s.OFF))
        self.assertEqual(self.layout.semantic(rs[1]),(s.OFF,(2,210,204)))
        self.assertTrue(all(o.sections[i]==d.sections[i] for i in range(11) if i!=8))
        self.assertEqual(self.layout.reframe(c,b""),b)

    def test_endpoints_require_source_support(self):
        self.f["roads"][1]["source"]=["b","d"]
        with self.assertRaisesRegex(ValueError,"source endpoints disagree"):
            self.prepared()

    def test_owner_mismatch_fails(self):
        self.f["sites"][0][1]=1
        with self.assertRaisesRegex(ValueError,"S7 owner"):
            self.prepared()

    def test_correct_direction_not_enough_without_approach(self):
        door=self.f["sites"][0][5]
        door[0]+=1
        with self.assertRaisesRegex(ValueError,"approached storage side"):
            self.prepared()

    def test_wrong_storage_side_on_reversed_edge(self):
        u=next(x for x in self.f["sites"] if x[2:4]==[1,0])
        u[5][1]=50008
        with self.assertRaisesRegex(ValueError,"approached storage side"):
            self.prepared()

    def test_non_sixth_position_fails(self):
        u=self.f["sites"][1]
        u[5][0]+=1; u[6][0]+=1
        with self.assertRaisesRegex(ValueError,"exact native sixths"):
            self.prepared()

    def test_multiple_street_connections_fail_even_when_key_available(self):
        # Top road's near side would hit an independently declared road.
        u=next(x for x in self.f["sites"] if x[2:4]==[0,0])
        u[5][1]=50038
        with self.assertRaisesRegex(ValueError,"competing physical approach"):
            self.prepared()

    def test_distinct_parity_still_not_a_proof_of_position(self):
        self.f["roads"][0]["modes"][1]=1
        for i,u in enumerate(x for x in self.f["sites"] if x[2:4]==[0,1]):
            u[4]=str(101+2*i)
        with self.assertRaisesRegex(ValueError,"ambiguous stock position"):
            self.prepared()

    def test_singleton_must_have_observed_midpoint(self):
        u=next(x for x in self.f["sites"] if x[2:4]==[1,1])
        u[5][0]=u[6][0]=1200
        with self.assertRaisesRegex(ValueError,"ambiguous stock position"):
            self.prepared()

    def test_missing_survey_is_not_interpolated(self):
        self.f["sites"].pop(1)
        with self.assertRaisesRegex(ValueError,"implicit address interpolated"):
            self.prepared()

    def test_duplicate_exact_address_fails_closed(self):
        u=deepcopy(self.f["sites"][0]); u[0]="second-equal-door"
        self.f["sites"].append(u)
        with self.assertRaisesRegex(ValueError,"duplicate exact city"):
            self.prepared()

    def test_suffix_is_not_a_numeric_alias(self):
        self.f["sites"][0][4]="100A"
        with self.assertRaisesRegex(ValueError,"unsupported numeric address"):
            self.prepared()

    def test_author_source_file_hash_is_checked_before_use(self):
        with tempfile.TemporaryDirectory() as od:
            out=Path(od)/"input.json"
            out.write_text(json.dumps(self.f))
            with self.assertRaisesRegex(ValueError,"witness file identity"):
                s.load_fixture(out)

    def test_private_output_only_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as od:
            at=Path(od)
            with self.assertRaisesRegex(ValueError,"fresh .NON_DRIVABLE"):
                s.private_write(at/"not-private",{"AUTHORED.raw":b"test"})
            self.assertFalse((at/"not-private").exists())
            out=at/"result.NON_DRIVABLE.s8"
            s.private_write(out,{"AUTHORED.raw":b"test"})
            with self.assertRaisesRegex(ValueError,"fresh .NON_DRIVABLE"):
                s.private_write(out,{"AUTHORED.raw":b"overwritten"})
            self.assertEqual((out/"AUTHORED.raw").read_bytes(),b"test")

if __name__=="__main__":
    unittest.main()
