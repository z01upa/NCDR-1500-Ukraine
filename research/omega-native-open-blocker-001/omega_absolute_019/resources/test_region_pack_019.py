"""Acceptance tests for region resources; the original fixture never changes."""
import copy
from pathlib import Path
import json
import os
import struct
import sys
import tempfile
import unittest

import address_evidence_019 as civic
import region_pack_019 as m
import zone_dependency_019 as zone

HERE=Path(__file__).resolve().parent
TREE="research/omega-native-open-blocker-001"
BASE18=Path(os.environ.get("OMEGA019_BASE18","/tmp/o19base"))
BASE17=Path(os.environ.get("OMEGA019_BASE17","/no/checkout17"))
BASE16=Path(os.environ.get("OMEGA019_BASE16","/no/checkout16"))


def localities():
    return [{"id":"ONE","name":"Іванівка","wire_label":"IVANIVKA A"},
            {"id":"TWO","name":"Іванівка","wire_label":"IVANIVKA B"}]


def streets():
    return [{"id":"STREET_ONE","locality":"ONE","name":"Центральна","wire_label":"CENTRAL A"},
            {"id":"STREET_TWO","locality":"ONE","name":"Центральна","wire_label":"CENTRAL B"},
            {"id":"STREET_THREE","locality":"TWO","name":"Центральна","wire_label":"CENTRAL C"}]


class Identity(unittest.TestCase):
    def setUp(self):
        self.index=civic.IdentityIndex(localities(),streets())

    def test_duplicate_locality_requires_stable_id(self):
        with self.assertRaisesRegex(ValueError, "explicit identity"):
            self.index.locality("  іванівка ")
        self.assertEqual(self.index.locality("ІВАНІВКА","TWO"),"TWO")

    def test_unique_street_under_other_city(self):
        self.assertEqual(self.index.street("TWO","ЦЕНТРАЛЬНА"),"STREET_THREE")
        with self.assertRaisesRegex(ValueError,"outside"):
            self.index.street("TWO","ЦЕНТРАЛЬНА","STREET_ONE")

    def test_duplicate_street_requires_stable_id(self):
        with self.assertRaisesRegex(ValueError,"explicit identity"):
            self.index.street("ONE","Центральна")
        self.assertEqual(self.index.street("ONE","Центральна","STREET_ONE"),"STREET_ONE")

    def test_normalize_canonically_but_not_apostrophe_rewrite(self):
        self.assertEqual(civic.visible_key("    КИЇВ\u00a0 "),civic.visible_key("Київ"))
        self.assertNotEqual(civic.visible_key("Імʼя"),civic.visible_key("Ім'я"))

    def test_house_suffix_not_dropped(self):
        a=self.index.key("ONE","STREET_ONE","21a")
        b=self.index.key("ONE","STREET_ONE","21")
        c=self.index.key("ONE","STREET_ONE","21а") # Cyrillic
        self.assertEqual(len({a,b,c}),3)
        self.assertEqual(a.number,b.number)
        for junk in ("001","21 a","21/2","0","-2","12⁴"):
            with self.subTest(junk=junk),self.assertRaises(ValueError):
                civic.house(junk)

    def test_qualified_wire_labels_unique(self):
        rows=localities()
        rows[1]["wire_label"]=rows[0]["wire_label"]
        with self.assertRaisesRegex(ValueError,"wire label"):
            civic.IdentityIndex(rows,streets())

    def test_identity_not_synthesized_from_unicode_name(self):
        rows=localities()
        rows[1]["id"]=rows[0]["id"]
        with self.assertRaisesRegex(ValueError,"locality identity"):
            civic.IdentityIndex(rows,streets())

    def test_wire_order_independent_of_input_order(self):
        flip=civic.IdentityIndex(list(reversed(localities())),list(reversed(streets())))
        self.assertEqual(self.index.wire(),flip.wire())

    def intake(self):
        x=dict(locality="ONE",street="STREET_ONE",number="21",building="BLDG_1",approach="ENTR_1")
        fields=[dict(locality="ONE",street="STREET_ONE",number="21",building="BLDG_1"),
              dict(building="BLDG_1",approach="ENTR_1",permission="PUBLISHED_MOTORCAR_ALLOWED",conditional=False),
              dict(building="BLDG_1",approach="ENTR_1",street="STREET_ONE",entrance_node="N0",
                   ordered_nodes=["N0","N1","N2"],side=1,position_class=4,typed_ends=[["N2",0],["N3",0]])]
        e=[dict(kind=k,source_sha256=str(j)*64,record_id="SOURCE_"+str(j),evidence=v)
           for j,(k,v) in enumerate(zip(("municipal_address","motorcar_access","topological_approach"),fields),1)]
        return x,e

    def test_neutral_real_intake_review_only(self):
        x,e=self.intake()
        o=civic.civic_intake(self.index,x,e)
        self.assertTrue(o["review_candidate"])
        self.assertFalse(o["driving_allowed"])
        self.assertFalse(o["real_map_emitted"])

    def test_building_record_alone_not_sufficient(self):
        x,e=self.intake()
        with self.assertRaisesRegex(ValueError,"missing evidence"):
            civic.civic_intake(self.index,x,e[:1])

    def test_nearest_different_topology_refused(self):
        x,e=self.intake()
        e[2]["evidence"]["ordered_nodes"]=["N0","N1","NEAREST"]
        with self.assertRaisesRegex(ValueError,"road connection"):
            civic.civic_intake(self.index,x,e)

    def test_private_conditional_or_other_approach_refused(self):
        for k,v in (("permission","PRIVATE"),("conditional",True),("approach","OTHER")):
            x,e=self.intake()
            e[1]["evidence"][k]=v
            with self.subTest(k=k),self.assertRaisesRegex(ValueError,"permission"):
                civic.civic_intake(self.index,x,e)

    def test_duplicate_candidate_intake_refused(self):
        x,e=self.intake()
        e.append(copy.deepcopy(e[-1]))
        with self.assertRaisesRegex(ValueError,"competing"):
            civic.civic_intake(self.index,x,e)

    def test_same_source_is_not_independent(self):
        x,e=self.intake()
        e[1]["source_sha256"]=e[0]["source_sha256"]
        with self.assertRaisesRegex(ValueError,"separately"):
            civic.civic_intake(self.index,x,e)


class Regional(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        m.context(BASE18,BASE17)
        sys.path.insert(0,str(HERE.parent/"road"))
        from profile_019 import make_region
        from mp0_container_018 import compile_profile
        import osm_bridge_018 as bridge
        a=BASE18/TREE/"omega_absolute_018/road"
        source,_=bridge.reviewed_fictional(bridge.parse_osm((a/"FICTIONAL-BRIDGES-018.osm").read_bytes()),
                        json.loads((a/"FICTIONAL-BRIDGES-018.json").read_bytes()))
        _,_,_,terrace=make_region(3,"terrace",base18=BASE18)
        cls.g={}
        cls.p={}
        cls.w={}
        cls.r={}
        for key,src,adapt in (("BRIDGE",source,m.bridge_spec),("TERRACE",terrace,m.terrace_spec)):
            for deck in "AB":
                road=compile_profile(BASE17,BASE16,src,deck)[2]
                tag=key+deck
                cls.g[tag]=road
                cls.p[tag]=adapt(road)
                cls.w[tag],cls.r[tag]=m.compile_pack(BASE16,road,cls.p[tag])

    def test_bridge_real_two_curated_search_domains(self):
        q,_=m.read_pack(self.g["BRIDGEA"],self.p["BRIDGEA"],self.w["BRIDGEA"])
        self.assertEqual(q["search"].receipt["search_domains"],2)
        self.assertEqual(len(set(q["city_of_rd"].values())),2)
        self.assertTrue(q["search"].find(b"WEST BRIDGE LAB",b"WEST LANE"))
        self.assertFalse(q["search"].find(b"EAST BRIDGE LAB",b"WEST LANE"))
        self.assertFalse(q["search"].find(b"BRIDGE LAB",b"WEST LANE"))
        self.assertEqual(q["pdx"]["rows"],(2,2))

    def test_bridge_holds_empty_corners_and_zone(self):
        w=self.w["BRIDGEA"]; r=self.r["BRIDGEA"]
        self.assertEqual(len(w),8)
        self.assertEqual(r["cartographic_roles_emitted"],7)
        self.assertFalse({"ZONE.CFG","IOF","IL"}&w.keys())
        self.assertFalse(r["physical_zone_written"])

    def test_terrace_directional_civic_relations_not_implied(self):
        w=self.w["TERRACEA"]; r=self.r["TERRACEA"]
        self.assertEqual(r["explicit_ildirections"],16)
        self.assertEqual(r["cartographic_roles_emitted"],9)
        # The fact that APPROACH says DIRECT does not require the reverse.
        d,_=m.read_pack(self.g["TERRACEA"],self.p["TERRACEA"],w)
        inv={s:k for k,s in d["street_ids"].items()}
        a,b=inv["LAB_APPROACH"],inv["LAB_DIRECT"]
        self.assertIn(b,{r[0] for r in d["corners"][a]})
        self.assertNotIn(a,{r[0] for r in d["corners"][b]})

    def test_byte_changed_edition_keeps_stable_plan_keys(self):
        for kind in ("BRIDGE","TERRACE"):
            a,b=(self.r[kind+l] for l in "AB")
            self.assertEqual(a["configuration_sha256"],b["configuration_sha256"])
            self.assertNotEqual(a["edition_sha256"],b["edition_sha256"])
            self.assertEqual(a["pdx_rows"],b["pdx_rows"])
            self.assertNotEqual(a["files"]["PDX"]["sha256"],b["files"]["PDX"]["sha256"])

    def test_every_actual_single_role_cross_edition_refused(self):
        for kind in ("BRIDGE","TERRACE"):
            a,b=(kind+q for q in "AB")
            for x,y in ((a,b),(b,a)):
                for k in self.w[x]:
                    with self.subTest(profile=x,role=k),self.assertRaises(ValueError):
                        m.read_pack(self.g[x],self.p[x],{**self.w[x],k:self.w[y][k]})

    def test_wrong_but_numeric_rd_city_ordinal_refused(self):
        w=self.w["BRIDGEA"]; b=bytearray(w["RD"])
        old=struct.unpack_from("<I",b,94)[0]
        struct.pack_into("<I",b,94,1-old)
        with self.assertRaisesRegex(ValueError,"ownership"):
            m.read_pack(self.g["BRIDGEA"],self.p["BRIDGEA"],{**w,"RD":bytes(b)})

    def test_conflicting_approach_or_parity_or_suffix_refused(self):
        for k,v in (("doorway_xy",[0,0]),("parity","ODD"),("number","20A"),("side",1),
                    ("access","NEAREST_BUILDING"),("position",2)):
            p=copy.deepcopy(self.p["TERRACEA"])
            p["addresses"][0][k]=v
            with self.subTest(k=k),self.assertRaises(ValueError):
                m.compile_pack(BASE16,self.g["TERRACEA"],p)

    def test_wrong_level_refused_even_at_same_xy(self):
        p=copy.deepcopy(self.p["TERRACEA"])
        p["addresses"][0]["endpoints"][0][1][2]=2
        with self.assertRaisesRegex(ValueError,"level"):
            m.compile_pack(BASE16,self.g["TERRACEA"],p)

    def test_two_approaches_for_same_actual_civic_key_refused(self):
        p=copy.deepcopy(self.p["TERRACEA"])
        x=copy.deepcopy(p["addresses"][0]); x["claim"]="OTHER_ENTRANCE"
        p["addresses"].append(x)
        with self.assertRaisesRegex(ValueError,"several"):
            m.compile_pack(BASE16,self.g["TERRACEA"],p)

    def test_undeclared_existing_s8_not_reused(self):
        p=copy.deepcopy(self.p["TERRACEA"]); p["addresses"].pop()
        with self.assertRaisesRegex(ValueError,"partial civic"):
            m.compile_pack(BASE16,self.g["TERRACEA"],p)

    def test_sparse_explicit_corner_groups_held_no_fake_rows(self):
        p=copy.deepcopy(self.p["TERRACEA"]); p["corners"].pop()
        w,r=m.compile_pack(BASE16,self.g["TERRACEA"],p)
        self.assertEqual(len(w),8)
        self.assertTrue(r["iof_held_rd_ordinals"])
        self.assertNotIn("IL",w)
        self.assertNotIn("IOF",w)

    def test_same_xy_wrong_typed_corner_refused(self):
        p=copy.deepcopy(self.p["TERRACEA"])
        p["corners"][0]["node"]="N2Y"
        p["corners"][0]["typed_xyz"][-1]=2
        with self.assertRaisesRegex(ValueError,"typed S4"):
            m.compile_pack(BASE16,self.g["TERRACEA"],p)

    def test_pdx_primary_secondary_selector_edit_isolated(self):
        idx="TERRACEA"
        from search_read_018 import unpack_physical
        baseline=self.w[idx]
        for kind in ("primary","secondary"):
            p=copy.deepcopy(self.p[idx]); p["catalogs"][0][kind][0][1]=7
            w,_=m.compile_pack(BASE16,self.g[idx],p)
            self.assertEqual({k for k in w if w[k]!=baseline[k]},{"PDX"})
            a,b=[unpack_physical(q["PDX"])[0] for q in (w,baseline)]
            self.assertEqual(sum(x!=y for x,y in zip(a,b,strict=True)),1)
            with self.assertRaisesRegex(ValueError,"selector"):
                m.read_pack(self.g[idx],self.p[idx],w)

    def test_saving_unsafe_name_or_overwrite_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            w,r=self.w["BRIDGEA"],self.r["BRIDGEA"]
            with self.assertRaisesRegex(ValueError,"disabled"):
                m.save(root/"release.iso",w,r)
            target=root/"chosen.NON_DRIVABLE"
            m.save(target,w,r)
            with self.assertRaisesRegex(ValueError,"fresh"):
                m.save(target,w,r)
            self.assertFalse((root/"release.iso").exists())


class Zone(unittest.TestCase):
    def zone_header(self):
        head=b"lab = LABTOPIC 0123 00000000"
        modes=bytearray(b"1"*50)
        for r,k in zip(zone.ROLES,zone.OFFSETS,strict=True):
            modes[k-1]=52 if r in ("RD","ABC") else 49
        return head+b" "+modes

    def test_separator_window_and_roles(self):
        stem,pivot,vec=zone.selectors(self.zone_header())
        self.assertEqual(stem,"LAB")
        self.assertEqual(pivot+29,57)
        self.assertEqual(sum(v==1 for v in vec.values()),8)
        names=zone.names(stem,vec)
        self.assertEqual(names["CTY"],"LABZ.CTY")
        self.assertEqual(names["RD"],"LAB.RD")
        self.assertNotIn("MP0",names)

    def test_short_window_considered_hold(self):
        with self.assertRaisesRegex(ValueError,"truncated"):
            zone.selectors(self.zone_header()[:57])

    def test_unmeasured_selector_rejected_not_interpreted(self):
        b=bytearray(self.zone_header())
        b[57]=ord("2")
        with self.assertRaisesRegex(ValueError,"unmeasured"):
            zone.selectors(bytes(b))

    def test_toc_display_distinct_from_lookup_identity(self):
        r=zone.description(b"Area: CITY TITLE\ndb: XYZ (Description)\n","XYZ")
        self.assertFalse(r["display_area_text_same_as_path_stem_on_this_disc"])
        self.assertFalse(r["display_area_used_as_lookup_stem"])
        with self.assertRaisesRegex(ValueError,"differ"):
            zone.description(b"Area: XYZ\ndb: ABC\n","XYZ")


if __name__=="__main__":
    unittest.main()
