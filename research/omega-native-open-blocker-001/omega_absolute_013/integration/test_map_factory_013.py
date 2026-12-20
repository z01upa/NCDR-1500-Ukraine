"""Mechanism-only unit tests; they are not original-media observations."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import map_factory_013 as m


class TestPlan(unittest.TestCase):
    def test_replay_all_peers_and_real_dependency(self):
        p=m.plan("campaign")
        self.assertEqual(set(m.ENTRY),{"sh4","storage","road","resources","navigation"})
        self.assertTrue(set(m.ENTRY) <= p.keys())
        self.assertEqual(p["coarse-baseline"]["after"],["h26"])
        self.assertEqual(p["graphics-binding"]["after"],["h26","coarse-baseline"])
        self.assertEqual(p["road"]["after"],["h26"])
        self.assertEqual(p["resources"]["after"],["h26"])
        self.assertIn("sh4cc_root",p["storage"]["inputs"])

    def test_profiles_do_not_substitute_empty_results(self):
        self.assertEqual(set(m.plan("held")),{"h26","revision-control"})
        self.assertEqual(set(m.plan("architecture")),{"sh4"})
        self.assertEqual(set(m.plan("navigation")),{"navigation"})
        self.assertEqual(set(m.plan("visual")),{"h26","coarse-baseline","graphics-binding"})

    def test_explicit_scope_and_no_fabricated_release(self):
        original={"base_commit":m.BASE,"release":m.NO_GO,"gates_promoted":[],
                  "installable":False,"physical_observation":False}
        m.evidence_scope(original)
        for changes in ({"base_commit":m.OLD_GRAPH},{"release":"GO"},
                        {"gates_promoted":["A01"]},{"physical_observation":True},
                        {"installable":True},{"live_w32a":True},{"permission_bits_written":True}):
            with self.subTest(changes=changes):
                with self.assertRaises(m.Refused):
                    m.evidence_scope(original|changes)

    def test_lock_cannot_choose_program_or_command(self):
        r=object.__new__(m.Replay)
        r.plan=m.plan("architecture")
        t=m.ENTRY["sh4"]
        r.lock={"lanes":{"sh4":{"code":{t:"b"*64},
                               "stdout":{"proof":"a"*64},
                               "command":"echo 1"}}}
        with self.assertRaises(m.Refused):
            r.snapshot_code()
        r.lock={"lanes":{"sh4":{"code":{"sh4/arbitrary.py":"b"*64},
                               "stdout":{"proof":"a"*64}}}}
        with self.assertRaises(m.Refused):
            r.snapshot_code()

    def test_stale_graph_return_before_data_read(self):
        with self.assertRaisesRegex(m.Refused,"exact strict MP0"):
            m.query_binding(Path("/does-not-exist"),"preview-200k",m.OLD_GRAPH)
        with self.assertRaisesRegex(m.Refused,"exact strict MP0"):
            m.query_binding(Path("/does-not-exist"),None,m.GRAPH)

    def test_release_guard_immutable(self):
        program=m.HERE/"map_factory_013.py"
        c=subprocess.run([sys.executable,"-B",str(program),"release-guard"],
                         capture_output=True,check=False)
        self.assertEqual(c.returncode,3)
        self.assertEqual(m.strict_load(c.stdout),
                         {"installable":False,"media_created":False,"release":m.NO_GO})

    def test_original_extent_requires_consistent_two_endian_copies(self):
        self.assertEqual(m.iso_both(b"\x00\x08\x08\x00"),2048)
        with self.assertRaisesRegex(m.Refused,"ambiguous dual-endian"):
            m.iso_both(b"\x00\x08\x10\x00")

    def test_crossed_original_rejected_before_open(self):
        iso=m.INPUT_FILES["benelux"][1]
        road={"media_sha256":iso,"original_mp0_sha256":m.ORIGINAL_MP0}
        nav={"original_BeNeLux_iso_sha256":iso,"original_MP0_sha256":"a"*64}
        storage={"original_media":{"sha256":iso}}
        with self.assertRaisesRegex(m.Refused,"did not use the same pinned"):
            m.bridge_original(Path("/not-used"),storage,road,road,nav)

    def test_ids_preserve_bytes_and_profiles(self):
        b=m.binding_record({"held":{"old":{}},"preview-200k":{"new":{}}})
        self.assertEqual(b["graph_sha256"],m.GRAPH)
        self.assertNotEqual(b["pairs"]["held"],b["pairs"]["preview-200k"])
        self.assertIs(b["held_navigation_resource_replaced"],False)
        self.assertIs(b["address_key_rebound"],False)


class TestTrees(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.top=Path(self.tmp.name)
        self.matrix=b"synthetic unit fixture matrix\n"
        self.matrix_sha=m.sha(self.matrix)

    def fixture(self,name):
        root=self.top/(name+".NON_DRIVABLE")
        lane=root/m.PRIVATE/"sh4"
        lane.mkdir(parents=True)
        (lane/"toy.txt").write_bytes(b"synthetic unit file\n")
        (root/m.MATRIX).write_bytes(self.matrix)
        (root/"DO-NOT-INSTALL.txt").write_bytes(m.NO_GO.encode())
        r={"schema":m.SCHEMA,"base_commit":m.BASE,"release":m.NO_GO,"gates_promoted":[],
           "physical_observation":False,"media_created":False,"native_route":False,
           "same_live_session":False,"installable":False,"profile":"architecture",
           "acceptance":{"groups":31,"historical":17,"matrix_sha256":self.matrix_sha,
                         "scoped_inherited":["B01","D05"],"new_full":0},
           "stages":{"sh4":{"private_inventory":m.tree_inventory(lane,output=True)}}}
        (root/m.REPORT).write_bytes(m.obj_bytes(r))
        return root

    def test_independent_tree_byte_comparison_and_missing_binding(self):
        a,b=self.fixture("A"),self.fixture("B")
        with patch.object(m,"MATRIX_SHA",self.matrix_sha):
            r=m.compare(a,b)
            self.assertEqual(r["identical_files"],4)
            self.assertTrue(r["comparison_only"])
            with self.assertRaisesRegex(m.Refused,"no actual graphics handoff"):
                m.query_binding(a,"held",m.GRAPH)
        with self.assertRaisesRegex(m.Refused,"two independent"):
            m.compare(a,a)

    def test_receipts_do_not_hide_equal_injected_file(self):
        a,b=self.fixture("A"),self.fixture("B")
        for k in (a,b): (k/m.PRIVATE/"sh4"/"toy.txt").write_bytes(b"changed in both\n")
        with patch.object(m,"MATRIX_SHA",self.matrix_sha):
            with self.assertRaisesRegex(m.Refused,"inventory differs"):
                m.compare(a,b)

    def test_replay_refuses_extra_stage_and_media(self):
        a=self.fixture("A")
        (a/m.PRIVATE/"extra").mkdir()
        with patch.object(m,"MATRIX_SHA",self.matrix_sha):
            with self.assertRaisesRegex(m.Refused,"extra private"):
                m.held_report(a)
        (a/"fixture.iso").write_bytes(b"unit only")
        with self.assertRaisesRegex(m.Refused,"optical image"):
            m.tree_inventory(a,output=True)

    def test_differences_not_reported_as_reproducible(self):
        a,b=self.fixture("A"),self.fixture("B")
        (a/m.PRIVATE/"sh4"/"toy.txt").write_bytes(b"changed only A\n")
        with self.assertRaisesRegex(m.Refused,"fingerprint differs"):
            m.compare(a,b)

    @unittest.skipUnless(sys.platform.startswith("linux"),"Linux transaction engine")
    def test_atomic_publish_never_replaces(self):
        a,b=self.fixture("A"),self.fixture("B")
        with self.assertRaises(FileExistsError):
            m.publish(a,b)
        self.assertTrue(a.is_dir())
        self.assertTrue(b.is_dir())


if __name__ == "__main__":
    unittest.main()
