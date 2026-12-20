"""Independent source, wire and private-public boundary tests; no OEM inputs."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import os
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import author_road_017 as author
import road_controls_017 as controls
import road_readback_017 as read


def base_repo():
    if "OMEGA017_BASE" in os.environ:
        return Path(os.environ["OMEGA017_BASE"])
    if Path("/tmp/o17base").is_dir():
        return Path("/tmp/o17base")
    p=Path(__file__).resolve()
    for root in p.parents:
        if (root/author.TREE/"omega_absolute_016/road/author_road_016.py").is_file():
            return root
    raise RuntimeError("Set OMEGA017_BASE to the exact detached OMEGA 016 checkout")


class Road017(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.repo=base_repo()
        cls.source=author.load_source(author.FIXTURE)
        cls.layout={k:author.compile_layout(cls.repo,cls.source,k) for k in ("A","B")}
        cls.a,cls.b=cls.layout["A"],cls.layout["B"]
        cls.raw=cls.a["pages_in_order"]

    def test_fixture_pin_is_canonical(self):
        self.assertEqual(read.canonical(self.source),author.FIXTURE.read_bytes())
        self.assertEqual(self.a["source_sha256"],author.FIXTURE_SHA)

    def test_road_ancestry_pin(self):
        self.assertEqual(author.exact(self.repo),read.BASE)
        with TemporaryDirectory() as t:
            subprocess.run(["git","init","-q",t],check=True)
            subprocess.run(["git","-C",t,"-c","user.name=Control","-c","user.email=control@example.invalid",
                            "commit","-q","--allow-empty","-m","Deliberately unrelated commit"],check=True)
            with self.assertRaisesRegex(ValueError,"immutable OMEGA016"):
                author.exact(Path(t))

    def test_monotone_X_required_and_accepted_by_separate_wire_reader(self):
        # A pre-existing independent normalizer imposes a real coordinate order.
        p=self.repo/"research/NCDR-224-Dnipro-Native-S0/tools/NCDR224_INDEPENDENT_VERIFIER.py"
        raw=read.bounded(p,20_000)
        self.assertEqual(read.sha(raw),"773f658ae1a67368eee1cd91fae72dbc94fc57496b9d5e9623b0e13bfdbce90c")
        spec=spec_from_file_location("_road017_external_oracle",p)
        oracle=module_from_spec(spec)
        exec(compile(raw,str(p),"exec"),vars(oracle))
        legacy,_=author.helpers(self.repo)
        g=legacy.graph(read.geometry_source(self.source))
        old=legacy.compile_layout(g,"A","MIXED")[0]
        with self.assertRaisesRegex(ValueError,"S0 X order"):
            oracle.read(old["A"])
        for page in self.raw.values():
            decoded=oracle.read(page)
            self.assertEqual(len(decoded["nodes"]),len(read.read_page(page).heads))
            self.assertTrue(all(a[0]<=b[0] for a,b in zip(decoded["coordinates"],decoded["coordinates"][1:])))

    def test_monotone_projection_does_not_upsert_metric_or_masks(self):
        legacy,_=author.helpers(self.repo)
        g=legacy.graph(read.geometry_source(self.source))
        _,_,old=legacy.compile_layout(g,"A","MIXED")
        decoded=legacy.rb.image(self.a["legacy_projection"],g.source,"A")
        self.assertEqual(old[2:4],decoded[2:4])
        self.assertEqual(old[-1],decoded[-1])
        for key,o in decoded[1].items():
            b=old[1][key]
            self.assertEqual(tuple(o[k] for k in ("flags","metric","s5_key")),tuple(b[k] for k in ("flags","metric","s5_key")))

    def test_named_s7_covers_every_actual_physical_copy(self):
        self.assertEqual(len(self.a["owners"]),18)
        self.assertEqual({r["rd"] for r in self.a["owners"]},{0,1,2,3})
        self.assertTrue(all(len(read.read_page(b).s7)==len(read.read_page(b).s5) for b in self.raw.values()))

    def test_S8_positive_survey_and_storage_side(self):
        actual={t["claim"]:(t["edge"],t["side"],t["number"],t["xy"],t["offset"]) for t in self.a["addresses"]}
        self.assertEqual(actual,controls.POSITIVE)
        self.assertEqual([len(read.read_page(self.raw[p]).s8) for p in "ABC"],[2,1,1])
        self.assertEqual({a["position_class"] for a in self.a["addresses"]},{4})

    def test_independent_twin_digests(self):
        self.assertTrue(author.compare_layouts(self.layout))
        self.assertNotEqual(self.a["revision_sha256"],self.b["revision_sha256"])
        self.assertNotEqual(self.a["edition_sha256"],self.b["edition_sha256"])
        self.assertNotEqual(self.a["common_prefix"],self.b["common_prefix"])
        self.assertEqual(self.a["metrics"],self.b["metrics"])
        self.assertEqual(set(sha for sha in self.a["page_sha256"].values() if sha in self.b["page_sha256"].values()),set())

    def test_three_reciprocal_pairs_and_blue_red_no_XY_alias(self):
        g=self.a
        self.assertEqual(len(g["peers"]),6)
        self.assertTrue(all(g["peers"][v]==k for k,v in g["peers"].items()))
        edges={o["edge"]:o for o in g["owners"] if o["part"]=="A"}
        blue,red=[edges[e] for e in ("BLUE","RED")]
        self.assertEqual(blue["ends"][1]["typed_xyz"][:2],red["ends"][1]["typed_xyz"][:2])
        self.assertNotEqual(blue["ends"][1]["typed_xyz"],red["ends"][1]["typed_xyz"])
        self.assertNotEqual(g["peers"][blue["s5_key"]],g["peers"][red["s5_key"]])
        self.assertNotEqual(blue["rd"],red["rd"])

    def test_continued_S4_with_grade_separation(self):
        names={h["node"]:h for h in self.a["heads"].values()}
        self.assertEqual(len(names["JOIN"]["arms"]),6)
        self.assertEqual({a["rd"] for a in names["JOIN"]["arms"]},{0,1,2,3})
        self.assertEqual(names["JOIN"]["typed_xyz"][:2],names["UPPER"]["typed_xyz"][:2])
        self.assertNotEqual(names["JOIN"]["ordinal"],names["UPPER"]["ordinal"])
        self.assertEqual({a["edge"] for a in names["UPPER"]["arms"]},{"UP_ROUTE"})

    def test_actual_local_policy_and_unsupported_ledger(self):
        g=self.a
        self.assertEqual(len(g["denied"]),8)
        self.assertEqual(len(g["veto"]),4)
        self.assertEqual(len(g["source_coverage"]),11)
        held=[o for o in g["source_coverage"] if not o["status"].endswith("-projected")]
        self.assertEqual(len(held),4)
        self.assertTrue(all(o["binding"] is None for o in held))

    def test_independent_eight_host_counterexamples(self):
        t=controls.offline(self.source,self.layout)
        self.assertEqual(len(t["negative_controls"]),8)

    def test_named_assignment_cannot_be_missing(self):
        src=deepcopy(self.source)
        del src["street_by_edge"]["FEED_ALT"]
        with self.assertRaisesRegex(ValueError,"street claim coverage"):
            author.compile_layout(self.repo,src,"A")

    def test_duplicate_visible_street_names_are_rejected(self):
        src=deepcopy(self.source)
        for k in ("stem","suffix"):
            src["streets"][3][k]=src["streets"][2][k]
        with self.assertRaisesRegex(ValueError,"duplicate or unbound RD"):
            read.street_domain(src)

    def test_invalid_source_property_cannot_supply_live_metadata(self):
        altered=deepcopy(self.source)
        altered["live_provider"]=True
        with self.assertRaisesRegex(ValueError,"unsupported synthetic source"):
            read.geometry_source(altered)

    def test_reader_rejects_foreign_edition_even_with_valid_pages(self):
        with TemporaryDirectory() as d:
            t=Path(d)/"scope.NON_DRIVABLE"
            author.publish_private(t,self.layout)
            ok=read.open_layout(t/"A",expected_edition=self.a["edition_sha256"])
            self.assertEqual(ok,self.a)
            with self.assertRaisesRegex(ValueError,"foreign disabled edition"):
                read.open_layout(t/"A",expected_edition=self.b["edition_sha256"])
            with self.assertRaisesRegex(ValueError,"foreign physical revision"):
                read.open_layout(t/"A",expected_revision=self.b["revision_sha256"])

    def test_altered_equal_size_sidecar_is_rejected(self):
        with TemporaryDirectory() as d:
            t=Path(d)/"scope.NON_DRIVABLE"
            author.publish_private(t,self.layout)
            p=t/"A"/"binding.json"
            altered=read.unique_json(p.read_bytes())
            # Keep page bytes and source untouched.
            altered["owners"][0]["s5_key"]^=1
            p.write_bytes(read.canonical(altered))
            with self.assertRaisesRegex(ValueError,"stale or altered binding"):
                read.open_layout(t/"A")

    def test_symlinked_member_refused(self):
        with TemporaryDirectory() as d:
            t=Path(d)/"scope.NON_DRIVABLE"
            author.publish_private(t,self.layout)
            p=t/"A"/"B.NON_DRIVABLE.page"
            save=t/"tmp"
            p.rename(save)
            p.symlink_to(save)
            with self.assertRaisesRegex(ValueError,"ordinary exact lab input"):
                read.open_layout(t/"A")

    def test_strict_policy_refuses_without_output_or_fake_pass(self):
        with TemporaryDirectory() as d:
            t=Path(d)/"scope.NON_DRIVABLE"
            cp=subprocess.run([sys.executable,"-B",author.__file__,"--repo",str(self.repo),
                               "--require-complete","--output",str(t)],capture_output=True,timeout=40)
            self.assertEqual(cp.returncode,3)
            self.assertEqual(cp.stdout,b"")
            self.assertFalse(t.exists())
            self.assertIn(b"relation/3010/8",cp.stderr)

    def test_output_fence_keeps_existing_bundle(self):
        with TemporaryDirectory() as d:
            t=Path(d)/"scope.NON_DRIVABLE"
            t.mkdir()
            preserved=t/"independent.txt"
            preserved.write_text("untouched",encoding="ascii")
            with self.assertRaisesRegex(ValueError,"fresh held-only"):
                author.publish_private(t,self.layout)
            self.assertEqual(preserved.read_text(encoding="ascii"),"untouched")
            with self.assertRaisesRegex(ValueError,"fresh held-only"):
                author.publish_private(Path(d)/"wrong.iso",self.layout)

    def test_duplicate_json_members_refused(self):
        with self.assertRaisesRegex(ValueError,"duplicate JSON key"):
            read.unique_json(b'{"alias":1,"alias":2}')

    def test_no_licensed_environment_is_required_for_portable_bundle(self):
        r,compiled,held=author.result(self.repo,self.source,None)
        self.assertEqual(set(compiled),{"A","B"})
        self.assertIsNone(held)
        self.assertIsNone(r["native"])
        self.assertEqual(r["gates_promoted"],[])
        self.assertFalse(r["live_provider"] or r["full_route_calculation"] or r["full_MP0_or_ISO_created"])


if __name__=="__main__":
    unittest.main()
