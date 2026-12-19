from pathlib import Path
from tempfile import TemporaryDirectory
import os
import unittest

from mp0_version_probe import (
    IDS, PROBE_ENDING, SIZE, build, derive_lab_slot, read_exact, sha, write_probe,
)

LABEL = "4.4.3"
FAMILY = "4.4."


def evidence():
    wire = LABEL.encode().ljust(16, b"\0")
    h19 = {"version":{"family":FAMILY},"corpus":[
        {"id":k,"iso_sha256":str(k),"version64":wire.hex()} for k in IDS]}
    regional = {"originals":[
      {"id":k,"iso_sha256":str(k),"rgb":{"mp0_format64":LABEL},
       "resource_projections":{"MP0":{"format64_projected":LABEL},
                               "CL":{"format64_projected":"4.4.4"}}}
        for k in IDS]}
    return h19,regional


class VersionProbeTest(unittest.TestCase):
    def test_plain_class_scoped_label(self):
        self.assertEqual(derive_lab_slot(*evidence()),(FAMILY,LABEL))

    def test_consensus_is_not_majority_vote(self):
        h,r=evidence()
        h['corpus'][0]['version64']=b"4.4.5".ljust(16,b"\0").hex()
        r['originals'][0]['rgb']['mp0_format64']='4.4.5'
        r['originals'][0]['resource_projections']['MP0']['format64_projected']='4.4.5'
        with self.assertRaisesRegex(ValueError,'no stable resource-class'):
            derive_lab_slot(h,r)

    def test_accept_only_eight_corpus_assignments(self):
        h,r=evidence()
        h["corpus"][-1]["id"]=IDS[0]
        with self.assertRaisesRegex(ValueError,'eight independent'):
            derive_lab_slot(h,r)

    def test_corrupt_slot_post_nul(self):
        h,r=evidence()
        h['corpus'][0]['version64']=b'4.4.3\x00junk'.ljust(16,b'\0').hex()
        with self.assertRaisesRegex(ValueError,'nonzero padding'):
            derive_lab_slot(h,r)

    def test_strict_slot_bound(self):
        h,r=evidence()
        h["corpus"][0]["version64"]="342e342e33"
        with self.assertRaisesRegex(ValueError,'unbounded MP0'):
            derive_lab_slot(h,r)

    def test_resource_type_required(self):
        h,r=evidence()
        r['originals'][0]['resource_projections']['CL']['format64_projected']=LABEL
        with self.assertRaisesRegex(ValueError,'discriminator'):
            derive_lab_slot(h,r)

    def test_reject_inconsistent_evidence_roots(self):
        h,r=evidence()
        r['originals'][0]['iso_sha256']="different known-disc pin"
        with self.assertRaisesRegex(ValueError,'cross-pin'):
            derive_lab_slot(h,r)

    def test_wrong_family(self):
        h,r=evidence()
        h['version']['family']='4.5.'
        with self.assertRaisesRegex(ValueError,'wrong observed'):
            derive_lab_slot(h,r)

    def test_new_fragment_only(self):
        with TemporaryDirectory() as td:
            path=Path(td)/("detached"+PROBE_ENDING)
            write_probe(path,b"x"*SIZE)
            self.assertEqual(path.read_bytes(),b"x"*SIZE)
            with self.assertRaises(FileExistsError):
                write_probe(path,b"y"*SIZE)
            self.assertEqual(path.read_bytes(),b"x"*SIZE)

    def test_refuses_either_unsafe_output_path_or_whole_file(self):
        with TemporaryDirectory() as td:
            root=Path(td)
            with self.assertRaisesRegex(ValueError,'visibly end'):
                write_probe(root/"BOX.MP0",b"x"*SIZE)
            with self.assertRaisesRegex(ValueError,'only a detached'):
                write_probe(root/("whole"+PROBE_ENDING),b"x"*4096)
            self.assertEqual(list(root.iterdir()),[])

    def test_full_git_data_pins_enforced_before_issuing_fragment(self):
        with TemporaryDirectory() as td:
            path=Path(td)/"source"
            path.write_bytes(b"xx")
            with self.assertRaisesRegex(ValueError,'pin mismatch'):
                read_exact(path,sha(b"x"),1)

    @unittest.skipUnless(os.environ.get("MF004_REPO"), "provide MF004_REPO for exact built header")
    def test_exact_mf002_source_probe(self):
        probe,r = build(Path(os.environ["MF004_REPO"]))
        self.assertEqual(len(probe),SIZE)
        self.assertEqual(probe[64:80],b"4.4.3".ljust(16,b"\0"))
        self.assertIn(b"NO_GO",probe[:32])
        self.assertEqual(r["output"]["changed_offsets"],[64,65,66,67,68])
        self.assertFalse(r["full_mp0_written"])
        self.assertFalse(r["live_media_read"])
        self.assertFalse(r["format_revision_policy_for_authored_media_established"])

if __name__ == "__main__":
    unittest.main()
