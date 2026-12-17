from dataclasses import replace
from hashlib import sha256
import unittest
from rebind import Snapshot, Row, rebind


def snap(mp0rd, roads, heads, ref):
    return Snapshot(*(sha256(b).hexdigest() for b in mp0rd),roads,heads,frozenset([ref]))


OLD = (b'old graph', b'old rd')
NEW = (b'new graph', b'new rd')
BEFORE, AFTER = Row(1,3,4097), Row(5,2,8195)
A = snap(OLD, (('A',1),('B',3)), (('node:a',4097), ('node:b',4098)), BEFORE)
B = snap(NEW, (('A',5),('B',2)), (('node:a',8195), ('node:b',4097)), AFTER)


class Gate(unittest.TestCase):
    def test_changed_parcel_key_and_ordinals(self):
        self.assertEqual(rebind(A,B,OLD,NEW,BEFORE), AFTER)

    def test_stale_graph_or_rd(self):
        for before, after in ((OLD, OLD), (NEW, NEW), (OLD, (NEW[0], OLD[1]))):
            with self.assertRaisesRegex(ValueError, 'revision mismatch'):
                rebind(A,B,before,after,BEFORE)

    def test_distinct_identity_at_same_location(self):
        # Adapter may report equal XY for node:a and node:b; gate never accepts XY.
        with self.assertRaisesRegex(ValueError, 'unverified new'):
            rebind(A,replace(B,references=frozenset({Row(5,2,4097)})),OLD,NEW,BEFORE)
        with self.assertRaisesRegex(ValueError, 'missing stable'):
            rebind(A,replace(B,heads=(('node:b',4097),)),OLD,NEW,BEFORE)
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            rebind(A,replace(B,heads=B.heads+(('node:a',8194),)),OLD,NEW,BEFORE)

    def test_no_implicit_or_reverse(self):
        with self.assertRaisesRegex(ValueError, 'explicit'):
            rebind(A,B,OLD,NEW,32768)
        with self.assertRaisesRegex(ValueError, 'unverified new'):
            rebind(A,replace(B,references=frozenset({Row(2,5,8195)})),OLD,NEW,BEFORE)
