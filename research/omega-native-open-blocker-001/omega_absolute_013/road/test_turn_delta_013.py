"""Independent authored shape unit tests (offline; never used as verified Siemens data)."""
from dataclasses import replace
from pathlib import Path
import struct
import tempfile
import unittest

import turn_delta_013 as m

REPO = Path(__file__).resolve().parents[4]
TYP = m.load(REPO, "omega_absolute_012/road/typed_incidence_012.py", "_o13_incidence_test")
GRAPH = "b1" * 32


def fixture(n=3, *, remote_bad=False, mark=0x300, outgoing_mask=0):
    """n local roads with ordered center slots [0..n), far targets 1..n."""
    if n <= 4:
        center = struct.pack("<BB" + n*"H", n, 0, *range(n)).ljust(10,b"\0")
    else:
        center = struct.pack("<BBBB" + n*"H", n, 0, 0, 0, *range(n))
    h2 = (2 if n>4 else 1)
    far = b"".join(struct.pack("<BBH6x", 17 if not remote_bad or e!=0 else 1,0,e)
                   for e in range(n))
    coords = struct.pack("<Hii", n+h2-1, 102, 202) + struct.pack("<Hh", 1, 0)*(n+h2-1)
    roads = b"".join(TYP.EDGE.pack(mark,0,0,outgoing_mask if e==1 else 0,0,0,e+h2,25+e)
                     for e in range(n))
    body = (coords,b"",b"",b"",center+far,roads,b"",b"",b"",b"",b"")
    idx,p = [],46
    for data,k in zip(body,(n+h2,0,0,0,n+h2,n,0,0,0,0,0),strict=True):
        idx += [p,k]
        p += len(data)
    return TYP.parse_page(TYP.SECTION.pack(*idx,0)+b"".join(body))


def target(inc, a=0, b=1):
    return m.Target(GRAPH,m.digest(inc.raw),42,0,m.LocalEnd(a,0),m.LocalEnd(b,0))


class TurnDelta(unittest.TestCase):
    def test_one_two_bit_roundtrips_keep_all_unrelated_records(self):
        inc=fixture()
        t=target(inc)
        plans = []
        for v in m.ROLES:
            raw, delta = m.compile_exclusions(inc,t,GRAPH,42,v)
            out=m.readback(inc,raw,t,delta,v,TYP.parse_page)
            plans.append(len(delta))
            self.assertEqual(inc.counts,out.counts)
            self.assertEqual(out.edges[0],inc.edges[0])
            self.assertEqual(out.edges[2],inc.edges[2])
        self.assertEqual(plans,[0,1,1,2])

    def test_eighth_slot_uses_top_bit(self):
        inc=fixture(8)
        t=target(inc, a=7)
        raw,delta=m.compile_exclusions(inc,t,GRAPH,42,"pair_only")
        self.assertEqual(delta,((inc.offsets[5]+14+4,0,128),))
        self.assertEqual(m.readback(inc,raw,t,delta,"pair_only",TYP.parse_page).edges[1][3],128)

    def test_same_geometry_but_wrong_physical_end_is_refused(self):
        inc=fixture()
        for change in (dict(incoming=m.LocalEnd(0,1)),dict(outgoing=m.LocalEnd(1,1))):
            with self.assertRaisesRegex(ValueError,"typed side"):
                m.compile_exclusions(inc,replace(target(inc),**change),GRAPH,42,"pair_only")

    def test_forged_boolean_end_or_head_refused(self):
        inc=fixture()
        for field in (dict(incoming=m.LocalEnd(True,0)),dict(outgoing=m.LocalEnd(1,False)),dict(head=False)):
            with self.assertRaisesRegex(ValueError,"not well typed"):
                m.compile_exclusions(inc,replace(target(inc),**field),GRAPH,42,"pair_only")

    def test_cross_graph_page_or_parcel_rejected_even_on_matching_numbers(self):
        inc=fixture()
        for graph, pg, p in (("bc"*32,inc,42),(GRAPH,fixture(outgoing_mask=4),42),(GRAPH,inc,43)):
            with self.assertRaisesRegex(ValueError,"different graph"):
                m.compile_exclusions(pg,target(inc),graph,p,"pair_only")

    def test_quarantined_foreign_advertisement_never_compiled(self):
        inc=fixture(remote_bad=True)
        self.assertTrue(inc.issues)
        with self.assertRaisesRegex(ValueError,"quarantined"):
            m.compile_exclusions(inc,target(inc),GRAPH,42,"pair_only")

    def test_already_masked_missing_marker_or_unknown_command_can_never_add_access(self):
        for inc in (fixture(outgoing_mask=1), fixture(mark=0x100), fixture(mark=0)):
            with self.assertRaisesRegex(ValueError,"originally unexcluded pair"):
                m.compile_exclusions(inc,target(inc),GRAPH,42,"pair_only")
        inc=fixture()
        with self.assertRaisesRegex(ValueError,"no qualifying"):
            m.compile_exclusions(inc,target(inc),GRAPH,42,"unblock")

    def test_independent_reader_rejects_same_size_delta_with_wrong_side(self):
        inc=fixture()
        t=target(inc)
        off = inc.offsets[5]+14+5
        changed=bytearray(inc.raw)
        changed[off]=1
        with self.assertRaisesRegex(ValueError,"declared S5 role"):
            m.readback(inc,bytes(changed),t,((off,0,1),),"pair_only",TYP.parse_page)

    def test_independent_reader_rejects_right_side_wrong_slot(self):
        inc=fixture()
        t=target(inc)
        off = inc.offsets[5]+14+4
        changed=bytearray(inc.raw)
        changed[off]=2
        with self.assertRaisesRegex(ValueError,"unexpected bit polarity, slot"):
            m.readback(inc,bytes(changed),t,((off,0,2),),"pair_only",TYP.parse_page)

    def test_direction_only_ambiguous_forward_mask_but_different_reverse(self):
        t=[(0,0,0x100),(1,0,0x200),(0,0,0x300)]
        other=[t[0],(1,1,0x200),t[2]]
        self.assertEqual(m.numeric_rows(t)[0],m.numeric_rows(other)[0])
        self.assertNotEqual(m.numeric_rows(t)[1],m.numeric_rows(other)[1])

    def test_byte_input_remains_immutable_and_input_hash_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            h=Path(temp)
            p=h/"normal"
            p.write_bytes(b"fixed bytes")
            alias=h/"alias"
            alias.symlink_to(p)
            with self.assertRaisesRegex(ValueError,"plain bounded file"):
                m.stable_file_sha(alias)
            self.assertEqual(m.stable_file_sha(p),m.digest(b"fixed bytes"))


if __name__ == "__main__":
    unittest.main()
