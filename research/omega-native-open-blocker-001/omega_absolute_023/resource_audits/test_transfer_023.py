from address_topology_023 import scan
from test_address_topology_023 import sample
from address_transfer_023 import inspect_transfers
import sqlite3,unittest
class Transfer(unittest.TestCase):
    def db(self,ids):
        c=sample(split=True)
        # Depart door node 2 ONLY on pedestrian way, not the original driveway.
        c.execute("UPDATE refs SET target_id=5 WHERE owner_kind='way' AND owner_id=11 AND target_id=2")
        c.execute("""INSERT INTO objects VALUES('way',80,'{"highway":"footway"}')""")
        c.executemany("INSERT INTO refs VALUES('way',80,?,'node',?,'')",enumerate(ids))
        scan(c)
        return c
    def test_mode_change_is_review_only(self):
        r=inspect_transfers(self.db([2,6,7]));self.assertEqual(r['candidate_rows'],1)
        self.assertEqual(r['counts']['single_combination_address_objects'],1);self.assertEqual(r['real_s8_written'],0)
    def test_incomplete_no_bridge(self):
        self.assertEqual(inspect_transfers(self.db([2,999,7]))['candidate_rows'],0)
    def test_loop_held(self):
        self.assertEqual(inspect_transfers(self.db([2,7,2]))['candidate_rows'],0)
