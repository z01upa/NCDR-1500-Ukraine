import unittest
from mp0_source_transport_audit import classified_tags


class SourceSemantics(unittest.TestCase):
    def test_no_implicit_access_from_forward(self):
        self.assertEqual(classified_tags({"oneway":"yes"}),("explicit_forward","unspecified"))

    def test_mode_priority(self):
        self.assertEqual(classified_tags({"oneway":"yes","oneway:motor_vehicle":"no",
             "oneway:motorcar":"-1","access":"yes","motor_vehicle":"no"}),
             ("explicit_reverse","explicit_no"))

    def test_contextual_direction_is_not_simple(self):
        for key in ("oneway:conditional","access:forward","motorcar:backward:conditional"):
            self.assertEqual(classified_tags({"oneway":"yes",key:"no"})[0],
                             "conditional_or_directional_unresolved")

    def test_missing_not_known_two_way(self):
        for path in ("residential","service"):
            self.assertEqual(classified_tags({"highway":path})[0],"direction_unspecified")
        self.assertEqual(classified_tags({"junction":"roundabout"})[0],"junction_default_not_resolved")
        self.assertEqual(classified_tags({"highway":"motorway"})[0],"motorway_default_not_resolved")

    def test_unknown_access_and_direction_not_normalized(self):
        self.assertEqual(classified_tags({"oneway":"reversible","motorcar":"private"}),
                         ("unrecognized","other_value_not_resolved"))


if __name__ == "__main__":
    unittest.main()
