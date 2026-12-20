"""Focused adversarial-data controls for *lab* address evidence intake, no media."""
from copy import deepcopy
from unittest import TestCase,main
from address_source_022 import canon,hx,assess_snapshot
from address_cohort_022 import screen_cohort

def data(number="20",domain="A",building="B1",door="D1",street="STREET1",locality="CITY1"):
    b=b"fixture-only"
    ev={
      "civic":{"locality":locality,"street":street,"house":number,"building":building},
      "permission":{"building":building,"approach":door,"vehicle":"motorcar","unconditional":True,"public":True,"contested":False},
      "survey":{"building":building,"approach":door,"street":street,"edition_sha256":hx(b),"edge_key":7,
                "typed_nodes":["L","R"],"access_xy_z":[5,1,0],"road_contact_xy_z":[5,0,0],"metric_space":"CONTROL",
                "side":"LEFT","position":[1,2]}}
    docs={}; pins={}
    for role,e in ev.items():
        authority="LOCAL-"+domain if role=="civic" else "LAB-"+role
        d=dict(role=role,authority=authority,record_id="S"+number,**{"from":"2025-01-01","through":"2027-01-01"},evidence=e)
        docs[role]=canon(d);pins[role]=dict(sha256=hx(docs[role]),authority=authority,record_id=d["record_id"])
    return docs,pins

def run(items):
    return screen_cohort(items,authority_domains={"LOCAL-A":"first","LOCAL-B":"second","LOCAL-C":"first"},
        mp0_bytes=b"fixture-only",edition_sha256=hx(b"fixture-only"),as_of="2026-12-21",
        read_edges=lambda b:[dict(key=7,street="STREET1",typed_nodes=["L","R"],xyz=[[0,0,0],[10,0,0]],metric_space="CONTROL",straight=True)])

class CivicCohort(TestCase):
    def test_empty(self):self.assertEqual((run([])["candidate_keys"],run([])["held_entries"]),(0,0))
    def test_one(self):self.assertEqual(run([data()])["candidate_keys"],1)
    def test_suffix_distinct_not_written(self):
        r=run([data(),data("20A")]);self.assertEqual((r["candidate_keys"],r["real_s8_emitted"]),(2,0))
    def test_shared_number_but_distinct_external_domains(self):
        self.assertEqual(run([data(domain="A"),data(domain="B")])["candidate_keys"],2)
    def test_competing_entries_same_domain_different_approach(self):
        r=run([data(),data(door="D2")]);self.assertEqual((r["candidate_keys"],r["held_entries"]),(0,2))
    def test_competing_origins_share_jurisdiction(self):
        self.assertEqual(run([data(domain="A"),data(domain="C")])["candidate_keys"],0)
    def test_unresolved_conflict_does_not_clear_scoped_address(self):
        bad=data(door="D2");bad[0]["permission"]+=b"x"
        r=run([data(),bad,data(number="22")]);self.assertEqual((r["candidate_keys"],r["held_entries"]),(1,2))
    def test_unverified_civic_key_holds_cohort(self):
        bad=data(number="22");bad[0]["civic"]+=b"x"
        self.assertEqual(run([data(),bad])["candidate_keys"],0)
    def test_batch_order_invariant(self):
        rows=[data(),data(domain="C",door="D2"),data(number="22")];self.assertEqual(run(rows),run(rows[::-1]))
    def test_unknown_authority_not_a_separate_domain(self):
        r=run([data(),data(domain="UNKNOWN")]);self.assertEqual(r["reasons"],{"HELD_DUE_TO_UNSCOPED_COMPETITOR":1,"UNSCOPED_CIVIC_ORIGIN":1})
    def test_identical_bytes_not_additional_witness(self):
        a=data();self.assertEqual(run([a,a])["held_entries"],2)

class Snapshot(TestCase):
    raw=b'<osm version="0.6"><node id="1"><tag k="addr:housenumber" v="20"/><tag k="entrance" v="yes"/></node><node id="2"/><way id="3"><nd ref="1"/><nd ref="2"/><tag k="highway" v="service"/><tag k="service" v="driveway"/><tag k="motorcar" v="yes"/></way></osm>'
    def scan(self,raw=None):
        b=self.raw if raw is None else raw
        return assess_snapshot(b,expected_sha256=hx(b))
    def test_positive_tag_and_contact_not_permission(self):
        r=self.scan();self.assertEqual(r["counts"]["address_nodes_on_motorcar_yes_driveway_endpoint"],1);self.assertEqual(r["real_s8_emitted"],0)
    def test_same_xy_is_not_same_osm_node(self):
        b=self.raw.replace(b'<node id="2"/>',b'<node id="2"/><node id="4"/>').replace(b'<nd ref="1"/>',b'<nd ref="4"/>')
        self.assertEqual(self.scan(b)["counts"]["address_nodes_on_driveway_endpoint"],0)
    def test_wrong_source_refused(self):
        with self.assertRaises(ValueError):assess_snapshot(self.raw,expected_sha256="0"*64)
    def test_ambiguous_source_refused(self):
        with self.assertRaises(ValueError):self.scan(self.raw.replace(b'<node id="2"/>',b'<node id="1"/>'))

if __name__=="__main__":main()
