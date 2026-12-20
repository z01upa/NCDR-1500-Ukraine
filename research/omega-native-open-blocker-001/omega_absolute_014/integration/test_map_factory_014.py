"""Tests for deterministic compiler wiring and actual decoded fixture consumers."""
from pathlib import Path
from struct import pack
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import map_factory_014 as mf
from physical_handoff_014 import address_binding, directed_corners, rebind_layouts, translate_slots, unpack_page


def page(groups, counts):
    offset = 46
    head = bytearray()
    for section, n in zip(groups, counts, strict=True):
        head += pack("<HH", offset, n)
        offset += len(section)
    return bytes(head) + b"\0\0" + b"".join(groups)


def example(reverse=False, alter=False, wrong_side=False, with_s8=False, wrong_s7=False):
    xy = [(40,50),(50,50),(60,50)]
    nodes = b"".join(pack("<Hii",0,*p) for p in xy)
    first = (1,0) if reverse else (0,1)
    sides = 0x10 if reverse else 0x20
    if wrong_side:
        sides = 0
    heads = (pack("<BB4H", 2|sides,0,*first,0,0)
             + pack("<BB4H",0x11,0,0,0,0,0) + pack("<BB4H",1,0,1,0,0,0))
    e0 = pack("<HHBBHHI",0x320,0,2 if reverse else 1,1,0,1,11 if alter else 10)
    e1 = pack("<HHBBHHI",0x320,0,1,1 if reverse else 2,2,0,10)
    owner = pack("<HBI",0,0,7)
    number = (pack("<HBI",0,0,99) if wrong_s7 else owner) + b"s8r!"
    return page((nodes,b"",b"",b"",heads,e0+e1,b"",owner,number if with_s8 else b"",b"",b""),
                (3,0,0,0,3,2,0,1,int(with_s8),0,0))


class Rebinding(unittest.TestCase):
    def test_detached_permutation_uses_endpoint_side(self):
        r = rebind_layouts(example(), example(reverse=True))
        self.assertEqual((r["moved_slots_count"],r["physical_s5_rows"]), (2,2))
        a,b = r["layout_a_sha256"],r["layout_b_sha256"]
        self.assertEqual(translate_slots(r,a,b,0,0,0,0)["destination_slot"],1)
        self.assertEqual(translate_slots(r,b,a,0,0,0,1)["destination_slot"],0)
        self.assertFalse(r["licenses_access"])

    def test_stale_slot_or_other_side_refused(self):
        r = rebind_layouts(example(), example(reverse=True))
        a,b = r["layout_a_sha256"],r["layout_b_sha256"]
        for key in ((0,0,0,1),(0,0,1,0),(1,0,0,0),(0,0,True,0)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                translate_slots(r,a,b,*key)

    def test_real_graph_digest_cannot_replace_fixture_digest(self):
        r = rebind_layouts(example(), example(reverse=True))
        with self.assertRaisesRegex(ValueError,"fictional page identities"):
            translate_slots(r,mf.GRAPH,r["layout_b_sha256"],0,0,0,0)

    def test_geometry_length_is_not_a_movable_slot(self):
        with self.assertRaisesRegex(ValueError,"changed evidence"):
            rebind_layouts(example(),example(reverse=True, alter=True))

    def test_negative_same_bytes_not_new_revision(self):
        with self.assertRaisesRegex(ValueError,"nontrivial"):
            rebind_layouts(example(),example())

    def test_wrong_endpoint_asserted_at_same_head_refused(self):
        with self.assertRaisesRegex(ValueError,"S4 endpoint"):
            rebind_layouts(example(), example(reverse=True, wrong_side=True))

    def test_reject_impossible_section_directory_bound(self):
        p = bytearray(example())
        p[32:34] = b"\xff\xff"
        with self.assertRaisesRegex(ValueError,"offsets"):
            unpack_page(bytes(p))

    def test_address_actual_bytes_bound_to_exact_owner(self):
        r = address_binding(example(), example(with_s8=True))
        self.assertEqual(r["authored_s8_rows"],1)
        self.assertEqual(r["addressed_physical_owner_keys"],1)
        self.assertNotEqual(r["baseline_sha256"],r["s8_page_sha256"])
        self.assertFalse(r["author_h26_modified"])

    def test_address_physical_non_address_modification_refused(self):
        with self.assertRaisesRegex(ValueError,"physical graph"):
            address_binding(example(),example(alter=True,with_s8=True))

    def test_address_wrong_owner_refused_despite_same_extent(self):
        with self.assertRaisesRegex(ValueError,"physical S7 owner"):
            address_binding(example(),example(with_s8=True,wrong_s7=True))


class Corners(unittest.TestCase):
    @staticmethod
    def fixture():
        def row(target, typed, name):
            return pack("<II",target,typed)+bytes(3)+name+b"\0"
        bodies=[row(1,9,b"A")+row(2,8,b"B"),row(0,8,b"X")+row(2,8,b"B"),
                row(0,9,b"X")+row(1,8,b"A")]
        i=0; head=b""
        for b in bodies:
            head+=pack("<IH",94+i,2)
            i+=len(b)
        return head,b"".join(bodies)

    def test_corner_selected_head_does_not_alias_reverse(self):
        io, il = self.fixture()
        r=directed_corners(io,il,3)
        self.assertEqual((r["0"][0],r["1"][0]),([1,9,"A"],[0,8,"X"]))

    def test_corner_invalid_pointer_fails_closed(self):
        io, il = self.fixture()
        with self.assertRaisesRegex(ValueError,"logical pointer"):
            directed_corners(b"\x00"+io[1:],il,3)


class Wiring(unittest.TestCase):
    def test_full_plan_includes_actual_cross_layer_dependencies(self):
        p = mf.plan("campaign")
        self.assertEqual(set(p["original-binding"]["after"]),{"storage","navigation"})
        self.assertEqual(set(p["typed-rebinding"]["after"]),{"road","resources","corners"})
        self.assertEqual(p["resources"]["after"],["h26"])
        self.assertFalse(set(mf.plan("held")) & {"sh4","storage","road","resources","corners","navigation"})

    def test_no_acceptance_promotion_allowed_from_peer(self):
        for r in ({"accepted_gates":["A01"]},{"live_ce_run":True},{"status":"GO"},
                  {"native_SetDestination_or_RouteCalculation":True},{"iso":True}):
            with self.subTest(r=r), self.assertRaises(ValueError):
                mf.require_no_go(r)

    def test_release_guard_exit_three_without_writing(self):
        with TemporaryDirectory() as tmp:
            p = Path(tmp)/"unsupported.NON_DRIVABLE"
            run = subprocess.run([sys.executable,"-B",str(mf.HERE/"map_factory_014.py"),
                                  "release-guard","--output",str(p)],capture_output=True)
            self.assertEqual(run.returncode,3)
            self.assertFalse(mf.strict_load(run.stdout)["installable"])
            self.assertFalse(p.exists())

    def test_common_original_relation_checks_actual_fixed_identity_before_any_read(self):
        exact = {"bytes":mf.INPUT_FILES["benelux"][0], "sha256":mf.INPUT_FILES["benelux"][1]}
        other = {"original":{**exact,"unchanged":True}}
        nav = {"original_BeNeLux_iso_sha256":exact["sha256"],"original_MP0_sha256":mf.GRAPH}
        with self.assertRaisesRegex(ValueError,"same original source"):
            mf.original_binding(Path("/nonexistent"),other,nav)

    def test_lock_cannot_supply_commands(self):
        arg = type("A", (), {})()
        runner = mf.Replay.__new__(mf.Replay)
        runner.args = arg
        runner.plan = {"sh4": {}}
        v = "0" * 64
        runner.lock = {"lanes": {"sh4": {"code": {mf.ENTRY["sh4"]: v},
                                       "stdout_sha256": v, "argv": ["ignored"]}}}
        with self.assertRaisesRegex(ValueError,"incorrect peer lock"):
            runner.snapshot_code()

    def test_output_cannot_use_symlink_artifact(self):
        with TemporaryDirectory() as tmp:
            d = Path(tmp)
            orig = d / "ordinary"
            orig.write_bytes(b"a")
            alt = d / "artifact"
            alt.symlink_to(orig)
            with self.assertRaisesRegex(ValueError,"symlink"):
                mf.file_record(alt)

    def test_role_roster_no_placeholders_as_completed(self):
        item={"roles":{k:{} for k in mf.ROLES},"held_roles":sorted(mf.BASE_HELD),
              "strict_graph":mf.GRAPH,"physical_s5_basis":116090}
        stats = mf.role_status({"h26":{"observed":item}})
        self.assertEqual(len(stats),12)
        self.assertEqual(sum(v=="held-disabled" for v in stats.values()),8)
        self.assertEqual(stats["PDX"],"partial-not-emitted")
        self.assertEqual(stats["ZONE.CFG"],"not-emitted")


if __name__ == "__main__":
    unittest.main()
