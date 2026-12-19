"""Independent controls for narrow framing evidence and exact typed linkage."""
from pathlib import Path
from types import SimpleNamespace as NS
import json
import unittest

import native_pdx_frame_009 as fr
import semantic_s5_binding_009 as sem


HERE=Path(__file__).parent
NS041=lambda a: NS(**a)


class Framing(unittest.TestCase):
    def test_known_lab_vectors(self):
        self.assertEqual(fr.expected_frame(0xa2,0,b''),bytes.fromhex('0200a20003a3'))
        self.assertEqual(fr.expected_frame(0x88,7,b''),bytes.fromhex('020e88000387'))
        body=bytes(range(8))
        out=fr.expected_frame(0xaf,4,body)
        self.assertEqual(out[4:-2],body)
        self.assertEqual(len(out),14)
        # Separate bitwise checksum oracle, not an authenticator.
        self.assertTrue(all(sum(x>>i&1 for x in out)%2==0 for i in range(8)))

    def test_refuse_outside_normal_abi(self):
        for trip in ((0x88,8,b''),(0x88,False,b''),(0xaf,1,b''),
                     (0x99,1,b''),(0x88,1,b'A')):
            with self.subTest(trip=trip), self.assertRaises(ValueError):
                fr.expected_frame(*trip)

    def test_stock_receipt_has_all_pairs_and_no_runtime_claim(self):
        r=json.loads((HERE/'NATIVE-PDX-FRAME-009.json').read_text())
        self.assertEqual(r['positive_stock_frames'],63)
        self.assertEqual(r['negative_stock_frames'],21)
        self.assertEqual(r['counter_wraps'],7)
        self.assertEqual(len(r['native_controls']),21)
        self.assertTrue(r["generic_component_parser_is_not_the_observed_destination_peer"])
        for key in ("system_synchronization_completed","transport_or_command_dispatched","provider_or_route_executed"):
            self.assertIs(r[key],False)
        observed=[]
        for row in r['native_controls'].values():
            self.assertEqual([f['command'] for f in row['frames']],['0xa2','0xaf','0x88'])
            observed.extend(f['sequence_index'] for f in row['frames'])
            self.assertEqual(row['single_bit_error_receiver_r8'],-1)
        self.assertEqual(observed,[i%8 for i in range(63)])


def source(tags=None, rel=None):
    return NS(nodes={1:((490000000,350000000),tags or {}),2:((490000000,350001000),{}),
                     3:((490000000,350002000),{})}, ways={9:((1,2,3),{"highway":"service"})},
              relations=rel or {})


def record(i,p=0,e=0,reverse=False):
    a,b=(3500000+10*i,4900000),(3500010+10*i,4900000)
    return dict(way=9,way_segment=i,parcel=p,s5=e,source_nodes=[1+i,2+i],
                xy=[b,a] if reverse else [a,b])


def graph(arc1=None, arc2=None, blocked=None, only=None):
    a=NS041(dict(way=9,offset=0,direction=1,source=1,target=2))
    b=NS041(dict(way=9,offset=1,direction=1,source=2,target=3))
    # Unit comparator uses a real ordered, hashable arc type from compiled
    # dataclasses; the manually guessed records are never a live route.
    from collections import namedtuple
    T=namedtuple("Arc","way offset direction source target")
    a=T(*vars(a).values()) if arc1 is None else arc1
    b=T(*vars(b).values()) if arc2 is None else arc2
    g=NS(outgoing={a.source:(a,),b.source:(b,)},blocked={a:{b}} if blocked else {},
         only={a:{b}} if only else {},census={'comparator_arcs':2})
    return NS(compile_graph=lambda x:g)


class Binding(unittest.TestCase):
    def test_preserved_source_and_added_node_constraints(self):
        a,b=source(),source({"barrier":"gate"},{3:("touching",)})
        sem.check_source(a,b)
        a.nodes[1][1]['barrier']='bollard'
        with self.assertRaisesRegex(ValueError,"existing node tag"): sem.check_source(a,b)

    def test_coordinate_or_way_drift_rejected(self):
        a,b=source(),source(); b.nodes[3]=((490000002,350002000),{})
        with self.assertRaisesRegex(ValueError,"coordinate"): sem.check_source(a,b)
        b=source(); b.ways[9]=((1,3,2),{"highway":"service"})
        with self.assertRaisesRegex(ValueError,"geometry universe"): sem.check_source(a,b)

    def test_orientation_and_distinct_copies(self):
        a,b,c=record(0),record(0,1,5,True),record(1,1,6)
        self.assertEqual(sem.orient(b,source()),((9,0),(1,5),-1,(1,2)))
        out=sem.bind(graph(blocked=True),source(),[a,b,c])
        self.assertEqual(out['coverage']['mapped_eligible_directed_occurrences'],2)
        self.assertEqual(out['coverage']['mapped_directed_physical_copies'],3)
        self.assertEqual(out['coverage']['no_mapped_pairs'],1)
        self.assertEqual(out,sem.bind(graph(blocked=True),source(),[b,c,a]))
        b['xy'].reverse()
        self.assertNotEqual(out['binding_sha256'],sem.bind(graph(blocked=True),source(),[a,b,c])['binding_sha256'])

    def test_missing_transitions_not_granted(self):
        out=sem.bind(graph(only=True),source(),[record(0)])
        self.assertEqual(out['coverage']['eligible_but_absent_from_geometry_profile'],1)
        self.assertEqual(out['coverage']['only_suppressed_unmapped_targets'],1)
        self.assertEqual(out['coverage']['only_mapped_incoming_with_no_eligible_exit'],1)

    def test_duplicate_physical_key_rejected(self):
        with self.assertRaisesRegex(ValueError,'duplicate typed'):
            sem.bind(graph(),source(),[record(0),record(1)])

    def test_receipt_duplicates_and_nonfinite_rejected(self):
        for inval in ('{"a":1,"a":2}', '{"a":NaN}'):
            with self.assertRaises(ValueError): sem.strict(inval)


if __name__=='__main__':
    unittest.main()
