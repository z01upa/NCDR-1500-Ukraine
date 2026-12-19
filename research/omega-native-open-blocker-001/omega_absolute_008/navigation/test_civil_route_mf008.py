"""Comparator controls; no network; test negative paths through independent graph or CLI."""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import civil_route_mf008 as m

HERE = Path(__file__).resolve().parent
OSM = HERE / "fixtures/closed-junction.osm"
COV = HERE / "fixtures/closed-junction.coverage.json"
PIN = sha256(OSM.read_bytes()).hexdigest()
CPIN = sha256(COV.read_bytes()).hexdigest()


class Comparator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = m.load_osm(OSM, PIN)
        cls.g = m.compile_graph(cls.src)

    def test_independent_exhaustive_shortest_over_edge_states(self):
        # Construct an independent tiny finite walk oracle directly from the fixture.
        # Not using comparator transition predicate or the comparator's distance lookup.
        allowed = {1: (2, 4), 4: (2,), 2: (3,), 6: (3,), 9: (10,), 10: (9,)}
        candidates = []

        def walk(u, prefix, cost):
            if u == 3:
                candidates.append((cost, prefix))
                return
            for v in allowed.get(u, ()):
                if v in prefix or (prefix[-2:] == (1,2) and v == 3):
                    continue
                # Independent Euclidean small-angle approximation sufficient to establish
                # which path is shortest; independent mm exactness is checked below.
                a, b = (self.src.nodes[x][0] for x in (u,v))
                delta = ((a[0]-b[0])**2 + (a[1]-b[1])**2)**0.5
                walk(v, (*prefix, v), cost+delta)
        walk(1, (1,), 0)
        r = m.shortest(self.g, 1, 3)
        self.assertEqual(min(candidates)[1], (r[0].source, *(a.target for a in r)))
        self.assertEqual([a.way for a in r], [102, 102, 103])
        self.assertEqual(sum(a.mm for a in r), 379643)

    def test_removing_restriction_changes_shortest_path(self):
        g = m.compile_graph(replace(self.src, relations={}))
        self.assertEqual([a.way for a in m.shortest(g, 1, 3)], [101, 103])

    def test_reverse_only_preserves_wire_direction(self):
        r = m.shortest(self.g, 6, 3)
        self.assertEqual([(a.way, a.direction) for a in r], [(105, -1)])
        self.assertIsNone(m.shortest(self.g, 3, 6))

    def test_private_and_limited_vehicle_tags_blocked(self):
        self.assertIsNone(m.shortest(self.g, 1, 5))
        self.assertIsNone(m.shortest(self.g, 1, 11))

    def test_barrier_and_distinct_coincident_node_not_spliced(self):
        self.assertIsNone(m.shortest(self.g, 1, 8))
        self.assertEqual(self.g.census["exclusions_by_reason"]["barrier_or_node_restriction_segments"], 2)
        self.assertEqual(self.src.nodes[2][0], self.src.nodes[9][0])
        self.assertIsNone(m.shortest(self.g, 1, 10))

    def test_no_default_legal_claim_or_snap(self):
        self.assertEqual(self.g.census["exclusions_by_reason"]["no_explicit_car_permission"], 1)
        self.assertIsNone(m.shortest(self.g, 1, 1))

    def test_only_unavailable_departure_has_no_fallback(self):
        modified = {201: ((("way",101,"from"), ("node",2,"via"), ("way",103,"to")),
                          {"type":"restriction","restriction":"only_straight_on"})}
        ways = self.src.ways | {103: (self.src.ways[103][0], self.src.ways[103][1] | {"motorcar":"no"}),
                               113: ((2, 6), {"highway":"residential","motorcar":"yes","oneway":"yes"})}
        g = m.compile_graph(replace(self.src, ways=ways, relations=modified))
        inbound = next(a for a in g.outgoing[1] if a.way == 101)
        self.assertFalse(m.legal(g, inbound, g.outgoing[2][0]))

    def test_same_way_no_u_turn_preserves_continuation(self):
        ns = {i: self.src.nodes[i] for i in (1,2,3)}
        ws = {101: ((1,2,3), {"highway":"residential","motorcar":"yes"})}
        rl = {201: ((("way",101,"from"),("node",2,"via"),("way",101,"to")),
                    {"type":"restriction","restriction":"no_u_turn"})}
        g = m.compile_graph(replace(self.src, nodes=ns, ways=ws, relations=rl))
        a = g.outgoing[1][0]
        opp, next_segment = g.outgoing[2]
        self.assertFalse(m.legal(g, a, opp))
        self.assertTrue(m.legal(g, a, next_segment))

    def test_quarantine_conditional_relation(self):
        (members, tags), = self.src.relations.values()
        g = m.compile_graph(replace(self.src, relations={201: (members, tags | {
            "restriction:conditional":"no_left_turn @ (20:00-22:00)"})}))
        self.assertEqual(g.census["quarantined_ways"], 2)
        self.assertEqual(g.census["quarantined_nodes"], 1)
        self.assertIsNone(m.shortest(g, 1, 3))

    def test_quarantine_via_way_instead_of_shortcut(self):
        members = (("way",101,"from"),("way",102,"via"),("way",103,"to"))
        g = m.compile_graph(replace(self.src, relations={201: (members, {
            "type":"restriction","restriction":"no_right_turn"})}))
        self.assertEqual(g.census["quarantined_ways"], 3)
        self.assertIsNone(m.shortest(g, 1, 3))

    def test_quarantine_ambiguous_inbound_at_midway_via(self):
        ways = self.src.ways | {101: ((1,2,8), {"highway":"residential","vehicle":"yes"})}
        g = m.compile_graph(replace(self.src, ways=ways))
        self.assertEqual(g.census["turns_by_reason"]["quarantined_unresolved_relations"], 1)

    def test_bad_relation_data_without_any_locatable_member_fails_closed(self):
        with self.assertRaisesRegex(m.InputError, "no mappable"):
            m.compile_graph(replace(self.src, relations={201: ((("way",999,"from"),),{
                "type":"restriction","restriction":"no_straight_on"})}))

    def test_missing_node_blocks_whole_way(self):
        g = m.compile_graph(replace(self.src, nodes={k:v for k,v in self.src.nodes.items() if k != 4}))
        self.assertEqual(g.census["exclusions_by_reason"]["missing_way_geometry"], 1)
        self.assertIsNone(m.shortest(g, 1, 3))

    def test_unresolved_reversible_or_dimensions_excluded(self):
        a = {"highway":"residential", "motorcar":"yes"}
        for case in ({"oneway":"reversible"}, {"maxheight":"4.5"}, {"oneway:motorcar:conditional":"no @ (Su)"},
                     {"motorcar:forward":"no"}, {"area":"yes"}, {"ford":"yes"}):
            self.assertEqual(m.permissions(a | case)[0], (), case)

    def test_xml_duplicate_dtd_and_hash_pin(self):
        tiny = b'<osm version="0.6"><node id="1" lat="0" lon="0"/><node id="1" lat="0" lon="0"/></osm>'
        dtd = b'<!DOCTYPE osm [<!ENTITY bad "z">]><osm version="0.6"/>'
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "bad.osm"
            for raw, msg in ((tiny, "duplicate"), (dtd, "DTD")):
                path.write_bytes(raw)
                with self.assertRaisesRegex(m.InputError, msg):
                    m.load_osm(path, sha256(raw).hexdigest())
        with self.assertRaisesRegex(m.InputError, "SHA-256 mismatch"):
            m.load_osm(OSM, "0" * 64)

    def cli(self, *args):
        return subprocess.run([sys.executable,"-B",str(HERE/"civil_route_mf008.py"),
                               str(OSM),"--osm-sha256",PIN,*args],
                              text=True, capture_output=True, check=False)

    def test_cli_requires_exact_scope_for_route(self):
        result = self.cli("--start", "1", "--end", "3")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["query"], "blocked_without_pinned_relation_coverage")

    def test_cli_mixed_coverage_and_source_rejected_even_with_updated_pin(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d) / "coverage.json"
            p.write_text(json.dumps(json.loads(COV.read_text()) | {"osm_sha256": "0"*64}))
            result = self.cli("--start","1","--end","3","--coverage",str(p),
                              "--coverage-sha256",sha256(p.read_bytes()).hexdigest())
            self.assertEqual(result.returncode, 2)
            self.assertIn("mixed snapshot", result.stderr)

    def test_cli_positive_distance_not_native_acceptance(self):
        result = self.cli("--start","1","--end","3","--coverage",str(COV),"--coverage-sha256",CPIN)
        self.assertEqual(result.returncode, 0, result.stderr)
        record=json.loads(result.stdout)
        self.assertEqual(record["path_segment_count"], 3)
        self.assertEqual(record["path_length_mm"], 379643)
        self.assertIs(record["native_siemens_execution"], False)
        self.assertEqual(record["release"], "BLOCKER 001 / NO_GO")


if __name__ == "__main__":
    unittest.main()
