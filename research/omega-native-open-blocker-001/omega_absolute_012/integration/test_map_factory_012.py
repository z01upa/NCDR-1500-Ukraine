from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import map_factory_012 as m


class ConvergenceTests(unittest.TestCase):
    def invoke(self,*args):
        out,err=io.StringIO(),io.StringIO()
        with redirect_stdout(out),redirect_stderr(err):
            return m.main(args),out.getvalue(),err.getvalue()

    def fixture_tree(self,parent,name,artifact=b"\x01"):
        p=parent/name; p.mkdir()
        (p/"a.mp0lab").write_bytes(artifact)
        (p/m.REPORT).write_bytes(m.obj_bytes({"schema":m.SCHEMA,"profile":"held","release":m.NO_GO,
                 "installable":False,"gates_promoted":[],"stages":{"h26":{}}}))
        return p

    def test_campaign_has_real_held_consumers_but_no_s10(self):
        p=m.plan("campaign")
        self.assertEqual(p["atlas"]["after"],["h26"])
        self.assertEqual(p["resources"]["after"],["h26"])
        self.assertEqual(p["revision-control"]["after"],["h26"])
        self.assertEqual(p["road"]["after"],["h26"])
        self.assertEqual(len(p),8)
        self.assertEqual(p["display-handoff"]["after"],["h26","atlas"])
        self.assertNotIn("historic_turns",str(p))
        self.assertNotIn("generic-four",str(p))

    def test_selected_profiles_only_execute_declared_parents(self):
        self.assertEqual(set(m.plan("architecture")),{"sh4"})
        self.assertEqual(set(m.plan("navigation")),{"navigation"})
        self.assertEqual(set(m.plan("road")),{"h26","road"})

    def test_lock_pins_do_not_provide_command_topology(self):
        self.assertEqual(m.ENTRIES["road"],"road/typed_incidence_012.py")
        self.assertNotIn("h26",m.ENTRIES)
        self.assertTrue(all(m.safe_key(k) for k in m.ENTRIES.values()))

    def test_reports_compare_complete_bytes_and_membership(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)
            a=self.fixture_tree(p,"a.NON_DRIVABLE"); b=self.fixture_tree(p,"b.NON_DRIVABLE")
            r=m.compare(a,b)
            self.assertEqual(r["identical_files"],2)
            self.assertFalse(r["gates_promoted"])
            (b/"a.mp0lab").write_bytes(b"\x02")
            with self.assertRaisesRegex(m.Refused,"membership or observed SHA"):
                m.compare(a,b)

    def test_same_directory_not_an_independent_replay(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)
            a=self.fixture_tree(p,"a.NON_DRIVABLE")
            with self.assertRaisesRegex(m.Refused,"two independent"):
                m.compare(a,a)

    def test_preview_handoff_is_distinct_byte_pair_without_role_substitution(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)
            coarse,held,out=[p/k for k in ("coarse","held","out")]
            for d in (coarse,held,out): d.mkdir()
            graph,older,receipt,new=b"held graph",b"old display",b"source proof",b"new display"
            for name,raw in ((m.PAIR_MP0,graph),(m.PAIR_FEA,older),
                             (m.frozen.PAIR_PIN,receipt)):
                (held/name).write_bytes(raw)
            def rec(raw):
                return {"bytes":len(raw),"sha256":m.sha(raw)}
            r={"schema":"omega012-h26-viewport-200000-coarse-author-lab-v1","base":m.REVS["011"],
               "gates_promoted":[],"status":m.NO_GO,"native_provider":False,"installable":False,
               "physical_test":False,"iso_created":False,"native_header_enabled":False,
               "actual_policy":{"author_display_policy_not_oem":True},
               "exact_input_fingerprints":{k:rec(v) for k,v in
                 ((m.PAIR_MP0,graph),(m.PAIR_FEA,older),(m.frozen.PAIR_PIN,receipt))},
               "artifacts":{m.PAIR_MP0:rec(graph),m.COARSE_FEA:rec(new)}}
            for name,raw in ((m.PAIR_MP0,graph),(m.COARSE_FEA,new),(m.COARSE_PROOF,m.obj_bytes(r))):
                (coarse/name).write_bytes(raw)
            pins={k:v["sha256"] for k,v in r["exact_input_fingerprints"].items()}
            with patch.object(m,"GRAPH",m.sha(graph)), patch.object(m,"FEA",m.sha(older)), \
                 patch.object(m.frozen,"PAIR_FILES",pins):
                proof=m.detached_display(r,coarse,held,out)
                self.assertEqual((out/m.COARSE_FEA).read_bytes(),new)
                self.assertEqual((held/m.PAIR_FEA).read_bytes(),older)
                self.assertEqual((out/m.PAIR_MP0).read_bytes(),graph)
                self.assertFalse(proof["replacement_for_any_held_H26_role"])
                r["exact_input_fingerprints"][m.PAIR_MP0]=rec(b"foreign graph")
                other=p/"never";other.mkdir()
                with self.assertRaisesRegex(m.Refused,"compiled on this H26 pair"):
                    m.detached_display(r,coarse,held,other)
                self.assertFalse(list(other.iterdir()))

    def test_symlink_refused_by_direct_comparison(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)
            a=self.fixture_tree(p,"a.NON_DRIVABLE"); b=self.fixture_tree(p,"b.NON_DRIVABLE")
            f=b/"a.mp0lab"; f.unlink(); f.symlink_to(a/"a.mp0lab")
            with self.assertRaises(m.Refused):
                m.compare(a,b)

    def test_media_member_in_laboratory_tree_refused(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)
            a=self.fixture_tree(p,"a.NON_DRIVABLE"); b=self.fixture_tree(p,"b.NON_DRIVABLE")
            (a/"fake.ISO").write_bytes(b"test"); (b/"fake.ISO").write_bytes(b"test")
            with self.assertRaisesRegex(m.Refused,"optical image outside"):
                m.compare(a,b)

    def test_gates_never_promotion_even_when_output_exists(self):
        with tempfile.TemporaryDirectory() as td:
            p=self.fixture_tree(Path(td),"a.NON_DRIVABLE")
            status,out,err=self.invoke("release-guard","--output",str(p))
            self.assertEqual(status,3)
            self.assertEqual(json.loads(out),{"release":m.NO_GO,"installable":False,"media_created":False})
            self.assertFalse(err)

    def test_no_overwrite_precedes_input_checks(self):
        with tempfile.TemporaryDirectory() as td:
            p=self.fixture_tree(Path(td),"a.NON_DRIVABLE")
            status,out,err=self.invoke("run","--output",str(p))
            self.assertEqual(status,2);self.assertFalse(out)
            self.assertIn("not overwriting",err)

    def test_unreviewed_input_needs_exact_shared_bases(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"never.NON_DRIVABLE"
            status,out,err=self.invoke("run","--profile","held","--output",str(p))
            self.assertEqual(status,2);self.assertFalse(out)
            self.assertIn("repo_011",err);self.assertFalse(p.exists())

    def test_ambiguous_json_rejected(self):
        for b in (b'{"x":2,"x":3}',b'{"x":NaN}'):
            with self.subTest(b=b),self.assertRaises(m.Refused):
                m.strict_load(b)


if __name__=="__main__":
    unittest.main()
