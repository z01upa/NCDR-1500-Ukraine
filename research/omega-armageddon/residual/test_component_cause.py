import unittest
from component_cause import analyze

class TestCause(unittest.TestCase):
    def test_bridge_internal_and_missing_endpoint(self):
        live={(1,0):(1,2),(2,0):(3,4)}
        missing={(3,0):(2,3),(4,0):(1,2),(5,0):(4,5)}
        r=analyze(live,missing)
        self.assertEqual(r['candidate_components'],2)
        self.assertEqual(r['source_component_piece_histogram'],{2:1})
        self.assertEqual(r['omitted_edges_between_live_components'],1)
        self.assertEqual(r['omitted_edges_internal_to_live_component'],1)
        self.assertEqual(r['omitted_edges_touching_missing_vertex'],1)
        self.assertEqual(r['omitted_incidence_per_artificial_end'],{1:3,2:1})
        self.assertEqual(r['all_source_dead_ends'],1)
        self.assertEqual(r['actual_source_dead_ends'],0)
        self.assertEqual(analyze(live|{(3,0):(2,3)}, {(4,0):(1,2),(5,0):(4,5)})['candidate_components'],1)
        with self.assertRaises(ValueError):analyze(live,live)
