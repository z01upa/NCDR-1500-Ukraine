import copy
from pathlib import Path
import tempfile
import unittest

import author_road_016 as a
import road_readback_016 as rb
from road_controls_016 import DIRECTION, PAIR, flip, offline_controls


class AuthorRoad016(unittest.TestCase):
    def setUp(self):
        self.source, _ = a.load_source(a.FIXTURE)
        self.g = a.graph(self.source)
        self.A, self.binding, self.dec = a.compile_layout(self.g,"A")

    def spec(self, name, part):
        return next(row for row in self.binding["owners"] if row["edge"]==name and row["part"]==part)

    def lookup(self, raw=None, bind=None, **kw):
        b=self.binding if bind is None else bind
        opts={"expected_revision":b["revision_sha256"],"part":"A","s5_key":self.spec("BLUE","A")["s5_key"],
              "local_side":0,"far_xyz":(300,0,-3)}
        opts.update(kw)
        return rb.resolve_peer(self.A if raw is None else raw,self.source,b,**opts)

    def test_exact_layout_identity_and_stable_semantics(self):
        B, other, _ = a.compile_layout(self.g,"B")
        self.assertEqual(self.binding["semantic_sha256"],other["semantic_sha256"])
        self.assertNotEqual(self.binding["revision_sha256"],other["revision_sha256"])
        self.assertEqual(self.binding["revision_sha256"],"c5e6a4b3b085c12255960356d15b7e240b9e14d5db10cb7228145f33c5cf609d")
        self.assertTrue(all(self.A[p]!=B[p] for p in self.A))

    def test_three_correspondences_bidirectional(self):
        self.assertEqual(len(self.dec[-1]),6)
        self.assertTrue(all(self.dec[-1][peer]==local for local,peer in self.dec[-1].items()))
        self.assertEqual(self.lookup()["physical_owner"]["part"],"B")
        self.assertFalse(self.lookup()["traffic_permission_proven"])

    def test_same_xy_different_typed_peer(self):
        self.assertEqual(next(row[-1] for row in self.dec[-2] if row[:2]==("BLUE","A")),2)
        self.assertEqual(self.lookup()["physical_owner"]["ends"][1]["typed_xyz"],[300,0,-3])
        with self.assertRaisesRegex(ValueError,"wrong signed foreign tuple"):
            self.lookup(far_xyz=(300,0,-2))
        with self.assertRaisesRegex(ValueError,"wrong signed foreign tuple"):
            self.lookup(local_side=1)

    def test_packed_s5_must_use_correct_parcel(self):
        with self.assertRaisesRegex(ValueError,"invalid local source key"):
            self.lookup(s5_key=(701<<12)|self.spec("BLUE","A")["ordinal"])

    def test_wide_s4_continuation_is_not_addressable(self):
        p=self.dec[0]["A"]
        h=next(i for i,n in self.dec[5]["A"].items() if n=="JOIN")
        self.assertEqual(len(p.heads[h]),6)
        self.assertNotIn(h+1,p.heads)
        self.assertEqual(p.local[h+1],(*p.local[h][:2],0))
        upper=next(i for i,n in self.dec[5]["A"].items() if n=="UPPER")
        self.assertNotEqual(h,upper)
        self.assertEqual(p.local[upper][:2],p.local[h][:2])
        self.assertNotEqual(p.local[upper][2],p.local[h][2])

    def test_raw_local_masks_and_direction_are_separate(self):
        self.assertEqual(self.dec[2],PAIR)
        self.assertEqual(self.dec[3],{("RED",0,"A"),("RED",0,"B"),("GREEN",1,"B"),("GREEN",1,"C")})
        self.assertEqual(len(PAIR&DIRECTION),2)
        turns=a.compile_layout(self.g,"A","TURNS")[2]
        dirs=a.compile_layout(self.g,"A","MARKERS")[2]
        self.assertEqual((turns[2],turns[3]),(PAIR,set()))
        self.assertEqual((dirs[2],dirs[3]),(set(),self.dec[3]))

    def test_digests_and_actual_byte_scope(self):
        reports, _, _ = a.build(self.g)
        for result in reports.values():
            self.assertEqual(result["turn_mask_bits_added"],8)
            self.assertEqual(result["marker_bits_cleared_in_physical_copies"],4)
            self.assertEqual(result["physical_s5"],18)
            self.assertTrue(result["geometry_and_metrics_unchanged"])

    def test_positive_and_negative_source_history(self):
        result=offline_controls(self.g,{L:a.compile_layout(self.g,L) for L in ("A","B")})
        self.assertTrue(result["held_history_not_projected"])
        self.assertNotEqual(result["held_history_a"],result["control_history_b"])
        self.assertEqual(len(result["negative_controls"]),6)
        self.assertEqual({r["status"] for r in self.binding["source_coverage"]},
                         {"via-way-history-not-local","barrier-policy-unconfirmed","access-policy-unconfirmed",
                          "scope-conditional-or-exempt","local-pair-projected","direction-veto-projected"})

    def test_wrong_source_or_layout_is_refused(self):
        with self.assertRaisesRegex(ValueError,"wrong transaction scope"):
            self.lookup(expected_revision="0"*64)
        B, _, _=a.compile_layout(self.g,"B")
        with self.assertRaisesRegex(ValueError,"stale physical revision"):
            self.lookup(raw=B)

    def test_rebound_sidecar_key_cannot_alias_different_owner(self):
        forged=copy.deepcopy(self.binding)
        forged["owners"][0]["s5_key"]+=1
        with self.assertRaisesRegex(ValueError,"altered physical sidecar"):
            self.lookup(bind=forged)

    def test_dropped_provenance_never_accepted(self):
        forged=copy.deepcopy(self.binding)
        forged["source_coverage"].pop()
        with self.assertRaisesRegex(ValueError,"dropped or changed raw source provenance"):
            self.lookup(bind=forged)

    def test_unilateral_direction_cannot_create_valid_pair(self):
        green=self.spec("GREEN","C")
        pos=rb.uint16(self.A["C"],20)+14*green["ordinal"]+1
        with self.assertRaisesRegex(ValueError,"reciprocal typed copy"):
            rb.image(dict(self.A,C=flip(self.A["C"],pos,1)),self.source,"A")

    def test_same_native_key_must_be_bound_to_exact_way_occurrence(self):
        s=copy.deepcopy(self.source)
        s["edges"][1][5:8]=s["edges"][0][5:8]
        with self.assertRaisesRegex(ValueError,"duplicate occurrence"):
            a.graph(s)

    def test_cannot_project_ambiguous_way_at_joint(self):
        s=copy.deepcopy(self.source)
        s["edges"][1][5:8]=[s["edges"][0][5],s["edges"][0][6],1]
        with self.assertRaisesRegex(ValueError,"multiple physical candidates"):
            a.graph(s)

    def test_no_untested_policy_widening(self):
        s=copy.deepcopy(self.source)
        rec=next(x for x in s["records"] if x["kind"]=="no_turn")
        rec["original"]["tags"]["except"]="bicycle"
        with self.assertRaisesRegex(ValueError,"not an exact unconditional local turn"):
            a.graph(s)

    def test_identity_and_policy_order_independent_of_source_serialization(self):
        s=copy.deepcopy(self.source)
        for k in ("nodes","edges","records"):
            s[k].reverse()
        deep=a.graph(s)
        self.assertEqual(deep.semantic_sha256,self.g.semantic_sha256)
        pages,binding,_=a.compile_layout(deep,"A")
        self.assertEqual((pages,binding),(self.A,self.binding))

    def test_no_unbound_original_member_order(self):
        s=copy.deepcopy(self.source)
        s["records"][0]["original"]["members"].reverse()
        with self.assertRaisesRegex(ValueError,"ordered source relation differs"):
            a.graph(s)

    def test_missing_member_page_rejected(self):
        with self.assertRaisesRegex(ValueError,"wrong transaction members"):
            rb.image(dict(A=self.A["A"],B=self.A["B"]),self.source,"A")

    def test_no_real_graph_scope(self):
        s=copy.deepcopy(self.source)
        s["scope"]="PRODUCTION"
        with self.assertRaisesRegex(ValueError,"only the fenced fictional schema"):
            a.graph(s)

    def test_duplicate_json_key_is_not_parser_dependent(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"dupe.json"
            f.write_text('{"scope":"lab","scope":"production"}',encoding="utf-8")
            with self.assertRaisesRegex(ValueError,"duplicate JSON member"):
                a.load_source(f)

    def test_private_export_never_overwrites(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"first.NON_DRIVABLE"
            a.publish_private(path,{"A":(self.A,self.binding,self.dec)})
            state={x.name:x.read_bytes() for x in (path/"A").iterdir()}
            with self.assertRaises(FileExistsError):
                a.publish_private(path,{"A":(self.A,self.binding,self.dec)})
            self.assertEqual(state,{x.name:x.read_bytes() for x in (path/"A").iterdir()})
            with self.assertRaisesRegex(ValueError,"fresh .NON_DRIVABLE"):
                a.publish_private(Path(d)/"improper",{"A":(self.A,self.binding,self.dec)})
