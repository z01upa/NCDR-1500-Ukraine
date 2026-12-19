from argparse import Namespace
from copy import deepcopy
import os
from pathlib import Path
from shutil import copy2, copytree
from tempfile import TemporaryDirectory
import unittest

import factory007_contract as c
import factory007_evidence as evidence
import factory007_readback as reader
import map_factory_007 as writer


HERE=Path(__file__).resolve().parent
DEFAULT_SOURCE=c.ROOT/"map_factory_002/Kharkiv-Kosmichna-MF002.osm"


def base_repo():
    configured=os.getenv("MF007_REPO")
    if configured:
        return Path(configured)
    for parent in HERE.parents:
        if (parent/c.ROOT/c.PREDECESSOR/"SHA256-MANIFEST.json").is_file():
            return parent
    raise ValueError("MF007_REPO must point at the pinned predecessor checkout")


class BudgetTests(unittest.TestCase):
    def fixture(self):
        b={"MP0":b"A"*2048,"FEA":b"B"*2049,"RD":b"C"*2047}
        states={k:dict(artifact=c.ref(k,b[k]) if k in b else None) for k in c.TARGETS}
        return b,states

    def test_lower_bound_uses_per_file_not_aggregate_rounding(self):
        bodies,states=self.fixture()
        opts=[3,4,5]
        doc=writer.layout(states,opts)
        self.assertEqual(doc["known_held_payload_bytes"],6144)
        self.assertEqual(doc["known_held_quantized_lower_bound"],4)
        self.assertEqual(doc["capacity_scenarios"][0]["result"],"LESS_THAN_ALREADY_HELD_ROUNDED_PAYLOAD")
        self.assertEqual(doc["capacity_scenarios"][1]["result"],"NO_FINAL_FIT_CLAIM_MISSING_INPUTS_OR_OVERHEAD")
        self.assertFalse(doc["final_fit_known"])
        self.assertEqual(reader.check_budget(c.pretty(doc),bodies,opts),doc)

    def test_exact_fit_does_not_permit_no_overhead_or_media(self):
        b,states=self.fixture()
        d=writer.layout(states,[4])
        for k in ("final_fit_known","including_filesystem_overhead","disc_layout_or_iso_generated"):
            with self.subTest(k=k),self.assertRaises(ValueError):
                reader.check_budget(c.pretty(dict(d,**{k:True})),b,[4])

    def test_order_not_input_order_and_no_default_capacity_assumed(self):
        self.assertEqual(writer.capacity_values(Namespace(capacity_quanta=[10,2,8])),[2,8,10])
        b,states=self.fixture()
        doc=writer.layout(dict(reversed(list(states.items()))),[])
        self.assertEqual(c.pretty(doc),c.pretty(writer.layout(states,[])))
        self.assertEqual(doc["capacity_scenarios"],[])
        self.assertEqual(reader.check_budget(c.pretty(doc),b,[]),doc)

    def test_scenarios_and_ledger_guards(self):
        opts=[4,5]
        b,states=self.fixture()
        doc=writer.layout(states,opts)
        for key,value in (("known_held_quantized_lower_bound",3),("known_held_payload_bytes",True),
                          ("missing_target_roles",[]),("original_media_extents",["example"])):
            with self.subTest(key=key),self.assertRaises(ValueError):
                reader.check_budget(c.pretty(dict(doc,**{key:value})),b,opts)
        for values in ([4,4],[False],[2.3],[0],[0x100000000],list(range(1,22))):
            with self.subTest(values=values),self.assertRaises(ValueError):
                writer.capacity_values(Namespace(capacity_quanta=values))

    def test_different_equal_length_bytes_are_not_same_resource(self):
        b,states=self.fixture()
        doc=writer.layout(states,[])
        false=dict(b,MP0=b"x"*2048)
        with self.assertRaisesRegex(ValueError,"wrong per-resource"):
            reader.check_budget(c.pretty(doc),false,[])

    def test_forged_new_receipt_tag_and_checksum_cannot_promote(self):
        with TemporaryDirectory() as folder:
            f=Path(folder)/"outside.json"
            f.write_bytes(c.pretty({"schema":"mf007-self-declared","release":"GO","sha256":"d"*64}))
            with self.assertRaisesRegex(ValueError,"unreviewed"):
                evidence.describe("not-reviewed", c.json_strict(f.read_bytes()),{})


class FrozenManifestTests(unittest.TestCase):
    def test_exact_historical_bytes(self):
        verified=c.frozen_scope(base_repo())
        self.assertEqual(verified["files_verified_from_pinned_prior_manifests"],270)
        self.assertEqual(len(verified["prior_manifests"]),4)
        self.assertTrue(verified["validator_v2"]["archival_payload_not_loaded_here"])
        self.assertFalse(verified["remote_main_pointer_asserted"])
        self.assertEqual(verified["prior_confirmed_gates"],0)

    def test_rejects_same_size_wrong_historical_member_under_exact_manifest(self):
        expected=base_repo()
        with TemporaryDirectory() as folder:
            target=Path(folder)
            for key in c.FREEZE:
                s=expected/c.ROOT/key
                t=target/c.ROOT/key
                t.mkdir(parents=True)
                manifest=copy2(s/"SHA256-MANIFEST.json",t)
                for member in c.json_strict(Path(manifest).read_bytes())["files"]:
                    copy2(s/member,t)
            for k in c.PRIOR_SINGLE:
                p=target/k
                p.parent.mkdir(parents=True,exist_ok=True)
                copy2(expected/k,p)
            c.frozen_scope(target)
            target_file=target/c.ROOT/c.PREDECESSOR/"map_factory_006.py"
            data=target_file.read_bytes()
            target_file.write_bytes(data[:-1]+b"x")
            with self.assertRaisesRegex(ValueError,"historical bytes"):
                c.frozen_scope(target)

    def test_archive_receipt_is_exact_prior_identity_not_an_executable(self):
        c.need(c.PUBLISHED_H26_INPUTS["h26"]!=c.PUBLISHED_H26_INPUTS["mf002"],"exact trap")
        self.assertEqual(c.ANCESTORS["OMEGA006"],c.BASE)
        self.assertEqual(c.FREEZE[c.PREDECESSOR][1],95)

    def test_strict_json_never_accepts_conflicting_fields(self):
        for d in (b'{"release":"NO_GO","release":"GO"}',b'{"bytes":NaN}',b'{"t":-Infinity}'):
            with self.subTest(doc=d),self.assertRaises(ValueError):
                c.json_strict(d)


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp=TemporaryDirectory()
        self.d=Path(self.temp.name)
        repo=base_repo()
        self.kw=dict(repo=repo,config=c.previous_root(repo)/"kosmichna-control.config.json",
                     mf002_zip=None,h26_zip=None,osm=repo/DEFAULT_SOURCE,pdx_rows=None,
                     capacity_quanta=[4,100], evidence=[],second=None)

    def tearDown(self):
        self.temp.cleanup()

    def make(self,name="A"):
        args=Namespace(**self.kw,output=self.d/(name+".NON_DRIVABLE"))
        result=writer.build(args)
        return args,result

    def test_full_real_cli_path_straight_receipt_and_distinct_clean_copies(self):
        a,manifest=self.make()
        b,another=self.make("B")
        self.assertEqual(manifest,another)
        self.assertEqual(set(manifest["typed_resources"]),set(c.TARGETS))
        self.assertEqual(manifest["held_resource_roles"],1)
        self.assertFalse(manifest["safety"]["iso_writer_available"])
        a.second=b.output
        proof=reader.verify(a)
        self.assertTrue(proof["both_output_trees_compared"])
        old=c.json_strict((a.output/c.NAMES["readback"]).read_bytes())
        self.assertEqual(old["verification"]["metric_readback"]["physical_s5"],252)
        self.assertEqual(old["verification"]["source_completeness"]["independently_retained"],234)

    def test_reject_alias_independent_verification(self):
        a,manifest=self.make()
        a.second=a.output
        with self.assertRaisesRegex(ValueError,"unaliased"):
            reader.verify(a)

    def test_staging_exists_never_overwrites_prior(self):
        a,manifest=self.make()
        with self.assertRaisesRegex(ValueError,"fresh"):
            writer.build(a)

    def test_typed_registry_changed_even_if_role_has_valid_older_digest(self):
        a,manifest=self.make()
        changed=deepcopy(manifest)
        changed["typed_resources"]["PDX"]["record_sha256"]=changed["typed_resources"]["MP0"]["record_sha256"]
        (a.output/c.NAMES["bundle"]).write_bytes(c.pretty(changed))
        with self.assertRaisesRegex(ValueError,"digest binding"):
            reader.verify(a)

    def test_extra_image_or_live_gate_cannot_appear(self):
        a,manifest=self.make()
        f=a.output/"nonpayload.iso"
        f.write_bytes(b"not a real image")
        with self.assertRaisesRegex(ValueError,"extra"):
            reader.verify(a)
        f.unlink()
        changed=deepcopy(manifest)
        changed["safety"].update(native_acceptance_observed=True,release="GO")
        (a.output/c.NAMES["bundle"]).write_bytes(c.pretty(changed))
        with self.assertRaisesRegex(ValueError,"non-release"):
            reader.verify(a)

    def test_fail_capacity_change_or_hardlink_in_output_capsule(self):
        a,_=self.make()
        a.capacity_quanta=[9]
        with self.assertRaisesRegex(ValueError,"aggregate"):
            reader.verify(a)
        a.capacity_quanta=[4,100]
        os.link(a.output/c.NAMES["bundle"],self.d/"alias")
        with self.assertRaisesRegex(ValueError,"duplicate-linked"):
            reader.verify(a)

    def test_bad_evidence_fails_without_a_partial_destination(self):
        p=self.d/"B.NON_DRIVABLE"
        kw=dict(self.kw,evidence=["invalid="+str(self.d/"fake.json")])
        with self.assertRaises(ValueError):
            writer.build(Namespace(**kw,output=p))
        self.assertFalse(p.exists())


if __name__=="__main__":
    unittest.main()
