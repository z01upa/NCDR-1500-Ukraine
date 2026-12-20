import copy
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import s8_evidence_014 as s

REPO=Path(os.environ["OMEGA014_REPO"]) if "OMEGA014_REPO" in os.environ else s.HERE.parents[3]
GRAPH="879db5c8a0065c3e00205248c2755171c9df3ec872432e1a8954ed7fd04f153e"


class EvidenceCompiler(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d=s.build_data(REPO)

    def mutation(self, role, key, change):
        docs=copy.deepcopy(s.inputs())
        change(docs[role][key])
        return docs

    def test_independent_wire_projection(self):
        _,layout,_,roads,base,pages,rejection,table,misses,graph=self.d
        self.assertEqual((len(roads),len(rejection),len(table),len(misses)),(9,15,11,20))
        self.assertEqual(graph,GRAPH)
        self.assertEqual([layout.Parcel.read(pages[p]).idx[8][1] for p in (7,23)], [3,3])
        self.assertTrue(all(layout.reframe(pages[p],b"")==base[p] for p in base))
        self.assertEqual({k for k in table if k[1]==0}, {(10,0,q) for q in (100,102,104,106,301,508,720)})

    def test_ordered_road_scope_across_parcels(self):
        table=self.d[7]
        a,b,c=table[10,0,100],table[11,1,100],table[10,0,720]
        self.assertEqual((a["physical_s5_key"],b["physical_s5_key"],c["physical_s5_key"]),(28672,94208,94209))
        self.assertEqual((a["slot"],b["slot"],c["slot"]),(0,1,0))

    def test_descending_range_for_reversed_storage(self):
        table=self.d[7]
        self.assertEqual([table[11,1,q]["range_class"] for q in (607,609,611)],[7,4,1])
        self.assertEqual([table[11,1,q]["slot"] for q in (607,609,611)],[0,0,0])

    def test_withhold_unobserved_and_sparse_but_safe_midpoint_survives(self):
        reasons=self.d[6]
        self.assertEqual(reasons["registry-only"],"no_independent_vehicle_survey")
        self.assertEqual(reasons["sparse-start"],"no_complete_native_span_or_sparse_endpoints")
        self.assertEqual(reasons["sparse-end"],"no_complete_native_span_or_sparse_endpoints")
        self.assertIn((10,0,502),self.d[8]); self.assertNotIn((10,0,502),self.d[7])
        self.assertIn((10,0,508),self.d[7])

    def test_do_not_treat_geometry_as_vehicle_approach(self):
        self.assertEqual(self.d[6]["geometry-only"],"civic_authority_not_established")
        self.assertEqual(self.d[6]["unresolved-barrier"],"vehicle_access_or_barrier_unconfirmed")
        self.assertEqual(self.d[6]["cross-parcel-obstruction"],"survey_path_touches_competing_physical_road")

    def test_same_xy_do_not_launder_other_rd(self):
        docs=self.mutation(2,"observations",lambda rows: rows[0].update(owner=1))
        d=s.build_data(REPO,docs=docs)
        self.assertEqual(d[6]["east-100"],"different_civic_and_typed_physical_owners")
        self.assertNotIn((10,0,100),d[7]); self.assertIn((11,1,100),d[7])

    def test_reversed_storage_provenance_required(self):
        def change(rows):
            r=next(x for x in rows if x["site"]=="reverse-100")
            r["storage"]=r["source"]
        d=s.build_data(REPO,docs=self.mutation(2,"observations",change))
        self.assertEqual(d[6]["reverse-100"],"different_civic_and_typed_physical_owners")
        self.assertNotIn((11,1,100),d[7])

    def test_same_civic_key_two_pages_stays_unresolved(self):
        self.assertEqual(self.d[6]["duplicate-east-civic"],"duplicate_or_unbound_exact_civic_key")
        self.assertEqual(self.d[6]["duplicate-west-civic"],"duplicate_or_unbound_exact_civic_key")
        self.assertNotIn((10,0,421),self.d[7])

    def test_keep_suffix_and_digit_aliases_unsupported(self):
        for n in (0,"0","01","720A","720А"," 720","720 ","262144","７２０"):
            self.assertIsNone(s.ordinal(n))

    def test_refuse_survey_replay_for_different_civic_door(self):
        docs=self.mutation(1,"claims",lambda rows: rows[0].update(door=[999,50007]))
        d=s.build_data(REPO,docs=docs)
        self.assertEqual(d[6]["east-100"],"civic_door_differs_from_survey_origin")

    def test_duplicate_survey_even_for_existing_site_is_not_accepted(self):
        docs=self.mutation(2,"observations",lambda rows: rows.append(dict(rows[0],approach_id="duplicate")))
        with self.assertRaisesRegex(ValueError,"orphan or duplicate independent survey"):
            s.build_data(REPO,docs=docs)

    def test_orphan_survey_is_not_a_civic_address(self):
        docs=self.mutation(2,"observations",lambda rows: rows[0].update(site="outsider"))
        with self.assertRaisesRegex(ValueError,"orphan or duplicate independent survey"):
            s.build_data(REPO,docs=docs)

    def test_wrong_storage_side_fails(self):
        docs=self.mutation(2,"observations",lambda rows: rows[0].update(source_side="right"))
        d=s.build_data(REPO,docs=docs)
        self.assertEqual(d[6]["east-100"],"survey_path_not_on_claimed_physical_side")

    def test_independent_source_pins_before_use(self):
        with TemporaryDirectory() as t:
            x=Path(t)
            for name in s.NAMES+("INPUTS-014.fixture.json",):
                (x/name).write_bytes((s.HERE/name).read_bytes())
            (x/s.NAMES[2]).write_bytes((x/s.NAMES[2]).read_bytes()+b" ")
            with self.assertRaisesRegex(ValueError,"fixture bytes changed"):
                s.inputs(x)

    def test_equal_best_distinct_singletons_fail_closed(self):
        def update_claim(x):
            x.append(dict(x[-3],site="another-safe",number="509",declaration="registry",door=[1760,50008]))
        def update_survey(x):
            source=next(y for y in x if y["site"]=="sparse-safe")
            x.append(dict(source,site="another-safe",approach_id="other",path=[[1760,50008],[1760,50000]]))
        docs=copy.deepcopy(s.inputs())
        update_claim(docs[1]["claims"])
        update_survey(docs[2]["observations"])
        d=s.build_data(REPO,docs=docs)
        self.assertEqual(d[6]["sparse-safe"],"ambiguous_equally_supported_native_ranges")
        self.assertEqual(d[6]["another-safe"],"ambiguous_equally_supported_native_ranges")
        self.assertNotIn((10,0,508),d[7]);self.assertNotIn((10,0,509),d[7])

    def test_query_bound_to_both_exact_graph_and_bytes(self):
        auth,_,_,_,base,pages,*_=self.d
        report=s.make_report(self.d,dict(state="not_executed"),None)
        with TemporaryDirectory() as t:
            out=Path(t)/"fresh.NON_DRIVABLE.s8"
            auth.private_write(out,{**s.files_of(base,pages),"RECEIPT.json":s.pretty(report)})
            h=s.lookup(self.d,out,GRAPH,10,0,"100")
            self.assertEqual(h["match"]["physical_s5_key"],28672)
            self.assertIsNone(s.lookup(self.d,out,GRAPH,11,0,"100")["match"])
            with self.assertRaisesRegex(ValueError,"different physical graph revision"):
                s.lookup(self.d,out,"00"*32,10,0,"100")
            with self.assertRaisesRegex(ValueError,"unsupported house number"):
                s.lookup(self.d,out,GRAPH,10,0,"100A")
            (out/"AUTHORED-007.raw").write_bytes(pages[23])
            with self.assertRaisesRegex(ValueError,"mixed or modified"):
                s.lookup(self.d,out,GRAPH,10,0,"100")
