import unittest
from house_geometry import Edge, choose_metric, project_metric, silhouette_result, access_track, safe_report

def edge(key=1, points=((0.,0.),(20.,0.),(20.,20.)), copies=(("S5_EDGE", 1, 2),)):
    return Edge((key, 0), points, copies)

class Contract(unittest.TestCase):
    def test_polyline_and_reverse(self):
        a=edge()
        p=choose_metric((25.,11.),[a])[1]
        self.assertEqual((p.distance,p.along,p.signed_lateral,p.chord),(5.,31.,-5.,1))
        self.assertGreater(abs(project_metric((25.,11.),edge(points=((0.,0.),(20.,20.))))[0].distance-p.distance),4)
        q=choose_metric((25.,11.),[edge(points=a.shape[::-1])])[1]
        self.assertEqual((q.along,q.signed_lateral),(9.,5.))
    def test_point_on_bend_is_not_universal(self):
        a=edge()
        self.assertEqual(choose_metric((17.,3.),[a])[0],"competing_geometry")
    def test_parallel_same_name(self):
        a=edge()
        b=edge(2, ((25.,0.),(25.,20.)), (("S5_EDGE",1,3),))
        self.assertEqual(choose_metric((22.5,11.),[a,b])[0],"competing_geometry")
    def test_endpoint_or_centerline(self):
        a=edge()
        self.assertEqual(choose_metric((-4.,-5.),[a])[0],"source_occurrence_endpoint")
        self.assertEqual(choose_metric((10.,.1),[a])[0],"side_not_separated")
    def test_reciprocal_copy(self):
        a=edge(copies=(("S5_EDGE",1,2),("S5_EDGE",2,4)))
        self.assertEqual(choose_metric((8.,5.),[a])[0],"multiple_s5_copies")
        with self.assertRaises(ValueError):edge(copies=(("S4_NODE",1,2),))
    def test_full_footprint_denies_alternate_side(self):
        a=edge(points=((0.,0.),(100.,0.)))
        q=[choose_metric(p,[a])[1] for p in ((10.,5.),(8.,5.),(12.,-5.))]
        self.assertEqual(silhouette_result(q[0],q[1:]),"silhouette_changes_side")
    def test_independent_shapely_distance_and_length(self):
        from shapely.geometry import LineString, Point
        a=edge(points=((0.,0.),(30.,0.),(30.,20.),(75.,30.)))
        line=LineString(a.shape)
        for xy in ((10.,5.),(31.6,9.),(40.,30.),(70.,35.)):
            p=choose_metric(xy,[a])[1]
            self.assertIsNotNone(p)
            self.assertAlmostEqual(p.along,line.project(Point(xy)))
            self.assertAlmostEqual(p.distance,line.distance(Point(xy)))
    def test_label_suffixes_are_not_numeric_fallback(self):
        from house_geometry import UNSIGNED_DECIMAL
        self.assertIsNotNone(UNSIGNED_DECIMAL.fullmatch("23"))
        for other in ("23а", "23/1", "23-25", "023", "٢٣"):
            self.assertIsNone(UNSIGNED_DECIMAL.fullmatch(other))
    def test_geometry_never_implies_access(self):
        self.assertEqual(access_track([],[]),"no_connected_approach_evidence")
        self.assertEqual(access_track([{}],[1]),"access_not_explicit")
        self.assertEqual(access_track([{"access":"private","motorcar":"yes"}],[1]),"restricted_or_conditional_approach")
        self.assertEqual(access_track([{"access":"yes","oneway":"yes"}],[-1]),"wrong_travel_direction")
        self.assertEqual(access_track([{"motor_vehicle":"yes"}],[1]),"explicit_source_track_not_current_access")
        self.assertIn('"author_records_emitted": 0',safe_report([("fixture","n","geometric_candidate","unconfirmed")],scope="synthetic"))
if __name__=="__main__":
    unittest.main()
