"""Independent numerical/format controls; not device or system acceptance."""
import struct
import unittest

from optical_media_011 import configuration, media_event, toc
from optical_atlas_011 import Level, SLOT_BITS, View, overlap


class CameraGrid(unittest.TestCase):
    grid=Level((-20,-10,24,23),(16,11),(3,4),(100,200,300),404,880,190)

    def test_real_interval_does_not_take_neighbour_at_east_boundary(self):
        self.assertEqual(self.grid.cells((-19,-9,-4,1)),(0,))
        self.assertEqual(self.grid.cells((-4,-9,0,1)),(1,))

    def test_one_coordinate_of_crossing_reads_both_tiles(self):
        self.assertEqual(self.grid.cells((-5,-9,-3,2)),(0,1,3,4))

    def test_bottom_north_partial_tile_and_signed_bounds(self):
        self.assertEqual(self.grid.tile(11),(12,23,25,24))
        self.assertEqual(self.grid.cells((24,23,26,25)),(11,))
        self.assertEqual(self.grid.cells((25,23,26,25)),())

    def test_non_square_axis_rotation_uses_conservative_envelope(self):
        north=View("n",5,(0,0),400,0).envelope(128,96)
        east=View("e",5,(0,0),400,1).envelope(128,96)
        self.assertLess(north[0],east[0])
        self.assertGreater(north[1],east[1])

    def test_visibility_slot_alpha_is_level_local(self):
        self.assertEqual(SLOT_BITS[4:13],(1,2,4,1,2,1,2,4,8))
        self.assertEqual(View("street",6,(0,0),400).bit,4)
        self.assertEqual(View("district",7,(0,0),400).bit,1)

    def test_bounding_edge_touch_is_not_intersection(self):
        self.assertFalse(overlap((0,0,1,1),(1,0,2,1)))
        self.assertTrue(overlap((0,0,2,1),(1,0,2,1)))


class OpticalReplies(unittest.TestCase):
    @staticmethod
    def cfg(current,flag):
        return struct.pack(">IHHHBBHBBHBB",16,0,current,0,3,8,16,0,0,8,flag,0)

    def test_eight_reports_cdrom_and_zero_empty(self):
        self.assertEqual(configuration(self.cfg(8,1))["current_profile"],8)
        self.assertEqual(configuration(self.cfg(0,0))["current_profile"],0)

    def test_contradictory_profile_bit_rejected(self):
        with self.assertRaisesRegex(ValueError,"current-profile"):
            configuration(self.cfg(0,1))

    def test_same_notification_code_does_not_echo_media_flag(self):
        a=media_event(bytes.fromhex("0004041002000000"))
        b=media_event(bytes.fromhex("0004041002020000"))
        self.assertEqual(a["event_code"],b["event_code"])
        self.assertIs(a["media_present"],False)
        self.assertIs(b["media_present"],True)
        self.assertEqual(a["actual_bytes_after_length"],6)
        self.assertIs(a["strict_mmc_length_matches"],False)

    def test_truncated_notification_rejected(self):
        with self.assertRaisesRegex(ValueError,"polled media event"):
            media_event(bytes.fromhex("000404100201"))

    def test_binary_msf_boundary(self):
        t=bytes.fromhex("0012010100140100000002000014aa0000010200")
        self.assertEqual(toc(t,msf=True)["leadout_lba"],4500)

    def test_msf_invalid_frame_rejected(self):
        t=bytes.fromhex("0012010100140100000002000014aa000001024b")
        with self.assertRaisesRegex(ValueError,"binary MSF"):
            toc(t,msf=True)

if __name__=="__main__":
    unittest.main()
