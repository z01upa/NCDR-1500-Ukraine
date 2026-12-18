import struct
import unittest

from author_policy import decide, require_road, type26_level_payload
from taxonomy import raw_records


class Regressions(unittest.TestCase):
    def test_symbol_stops_author_road_even_at_all_slots(self):
        for kind in range(20,27):
            with self.subTest(kind=kind):
                self.assertEqual(decide(kind,15,0,"road_line").eligible_slots,(0,1,2,3))
                with self.assertRaisesRegex(ValueError,"special symbol"):
                    require_road(kind,15,0)

    def test_shared_graph_chord_is_not_author_mapping(self):
        for kind in (14,35,55):
            with self.assertRaisesRegex(ValueError,"source-to-road"):
                require_road(kind,7,1)

    def test_slot_mask_is_not_cumulative(self):
        self.assertEqual(decide(190,2,3,"unknown").eligible_slots,(1,))
        self.assertEqual(decide(195,1,3,"symbol").eligible_slots,(0,))
        self.assertEqual(decide(155,3,1,"unknown").eligible_slots,(0,1))

    def test_symbol_policy_preserves_verified_coordinates(self):
        body=struct.pack(">iihh",40,90,20,0)
        fine=struct.pack(">BBHiiiB",26,64,0,2,40,90,15)+b"REST\0"+body
        for level,mask in ((1,7),(2,3)):
            r=type26_level_payload(fine,level,confirmed_symbol=True)
            self.assertEqual(r,fine[:16]+bytes([mask])+b"  \0"+body)
        self.assertIsNone(type26_level_payload(fine,3,confirmed_symbol=True))
        with self.assertRaises(ValueError):
            type26_level_payload(fine,1,confirmed_symbol=False)

    def test_layout_requires_complete_record_consumption(self):
        road=struct.pack(">BBHiiiB",20,0,0,2,0,0,15)+bytes(13)
        self.assertEqual(len(list(raw_records(road,1))),1)
        for data,count in ((road[:-1],1),(road+bytes(1),1),(road,2),(road,0)):
            with self.assertRaises(ValueError):
                list(raw_records(data,count))


if __name__=="__main__":
    unittest.main()
