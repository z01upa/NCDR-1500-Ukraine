from copy import deepcopy
from hashlib import sha256
import io
import json
import os
from pathlib import Path
from struct import pack
import unittest
import zipfile

from build_hierarchy import CONTROLS, CTY_SHA, build
from city_hierarchy import asc_record_fields, compile_hierarchy
from h5_verify import decode_zip1
from read_hierarchy import trace
from verify_hierarchy import verify


def fixture(names):
    return (b"SIEMENS\0"+bytes(76)+pack("<HII",3,len(names),94+178*len(names))+
            b"".join(pack("<I",i)+bytes(30)+label.ljust(144,b"\0") for i,label in enumerate(names)))


def compile_fixture(names, refs, joins):
    raw=fixture(names)
    pin=sha256(raw).hexdigest()
    fields=compile_hierarchy(raw,expected_cty_sha256=pin,city_to_cny=refs,cny_to_stt=joins,
        cny_labels=(b"DISTRICT",)*len(joins),stt_labels=(b"REGION",)*len(set(joins)))
    return raw,pin,fields


class H7Tests(unittest.TestCase):
    def test_257_group_rollover_with_cross_group_prefix(self):
        n=257
        raw,pin,parts=compile_fixture(tuple(f"TEST {i:03}".encode() for i in range(n)),
                                      tuple(range(n)),tuple(range(n)))
        self.assertEqual(parts["asc_group_tags"][-3:],bytes((254,255,0)))
        self.assertEqual(trace(raw,pin,parts)[-1][:3],(256,256,256))

    def test_identical_names_can_retain_distinct_ids(self):
        names=(b"SAME",b"SAME")
        raw,pin,parts=compile_fixture(names,(0,1),(0,0))
        self.assertEqual([path[:3] for path in trace(raw,pin,parts)],[(0,0,0),(1,1,0)])
        _,_,other=compile_fixture(names,(0,1),(0,1))
        self.assertEqual(parts["asc_name_stream"],other["asc_name_stream"])
        self.assertNotEqual(parts["asc_group_tags"],other["asc_group_tags"])
        self.assertEqual([path[:3] for path in trace(raw,pin,other)],[(0,0,0),(1,1,1)])

    def test_corrupted_or_mixed_spans_fail(self):
        raw,pin,parts=compile_fixture((b"CITY ALPHA",b"CITY BETA"),(0,1),(0,1))
        _,_,other=compile_fixture((b"CITY ALPHA",b"CITY BETA"),(0,1),(0,0))
        for key,replacement in (
            ("cty_cny_ref_le16",b"\x01\x00\x00\x00"),
            ("cny_self_stt_le16_pairs",other["cny_self_stt_le16_pairs"]),
            ("stt_self_le16",other["stt_self_le16"]),
            ("asc_group_tags",b"\0\0"),
            ("asc_name_stream",parts["asc_name_stream"][:-1]),
            ("stt_label_slots",parts["stt_label_slots"][:-1]+b"X"),
            ("cny_label_slots",b"\0"*72),
            ("unexpected_file",b"anything"),
        ):
            mutated=deepcopy(parts)
            mutated[key]=replacement
            with self.assertRaises(ValueError,msg=key):
                trace(raw,pin,mutated)
        with self.assertRaises(ValueError):
            trace(fixture((b"OTHER",b"CITY BETA")),pin,parts)

    def test_recovered_asc_directory_and_encoder_boundaries(self):
        stream,directory=asc_record_fields((b"K",b"K",b"B",b"P",b"Z"))
        self.assertEqual(stream,b"K\0K\0B\0P\0Z\0")
        self.assertEqual(int.from_bytes(directory[9*4:10*4],"big"),0)  # K
        self.assertEqual(int.from_bytes(directory[0:4],"big"),0xffffffff)  # declining B
        self.assertEqual(int.from_bytes(directory[14*4:15*4],"big"),3)  # P
        self.assertEqual(int.from_bytes(directory[24*4:25*4],"big"),4)  # Z
        for n, compressed in ((2,False),(3,True),(30,True),(31,False),(32,False),(33,False)):
            first=b"A"*n+b"X"
            second=b"A"*n+b"Y"
            data,_=asc_record_fields((first,second))
            self.assertEqual(data,first+b"\0"+(bytes((n,))+b"Y" if compressed else second)+b"\0")
        data,_=asc_record_fields((b"LONG NAME",b"LONG"))
        self.assertEqual(data,b"LONG NAME\0LONG\0")
        raw,pin,fields=compile_fixture((b"KHARKIV",b"PISOCHYN"),(0,1),(0,0))
        fields["asc_directory_be32"]=b"\xff"*104
        with self.assertRaisesRegex(ValueError,"directory boundary"):
            trace(raw,pin,fields)

    def test_unknown_source_cannot_be_inferred(self):
        raw=fixture((b"A",b"B"))
        pin=sha256(raw).hexdigest()
        for refs,joins in (((0,0),(0,1)),((0,1),(1,0)),((1,1),(0,)),((0,True),(0,0))):
            with self.assertRaises(ValueError):
                compile_hierarchy(raw,expected_cty_sha256=pin,city_to_cny=refs,cny_to_stt=joins,
                                  cny_labels=(b"LOWER",),stt_labels=(b"UPPER",))

    @unittest.skipUnless(os.getenv("H7_INPUT"),"requires the two pinned H6 packages")
    def test_both_real_h6_packages(self):
        for profile,stem in (("kharkiv","KHARKIV"),("greater","KHARKIV-PISOCHYN")):
            src=(Path(os.environ["H7_INPUT"])/f"H6-{stem}.NON_DRIVABLE.zip").read_bytes()
            candidate=build(profile,src)
            self.assertEqual(candidate,build(profile,src))
            self.assertEqual(verify(profile,src,candidate)["controls_verified"],len(CONTROLS[profile]))
            if profile=="greater":
                # A syntactically valid name swap, with its member digest recomputed,
                # still violates the independently pinned explicit plan.
                with zipfile.ZipFile(io.BytesIO(candidate)) as file:
                    members={n:file.read(n) for n in file.namelist()}
                m=json.loads(members["H7-MANIFEST.json"])
                part=m["controls"]["shared_stt_distinct_cny"]["fields"]["cny_label_slots"]
                raw=members[part["path"]]
                swapped=raw[36:]+raw[:36]
                members[part["path"]]=swapped
                part["sha256"]=sha256(swapped).hexdigest()
                members["H7-MANIFEST.json"]=json.dumps(m).encode()
                reconstructed=io.BytesIO()
                with zipfile.ZipFile(reconstructed,"w") as file:
                    for key,value in members.items():file.writestr(key,value)
                with self.assertRaisesRegex(ValueError,"decoded chain"):
                    verify(profile,src,reconstructed.getvalue())
            with zipfile.ZipFile(io.BytesIO(src)) as prior, zipfile.ZipFile(io.BytesIO(candidate)) as out:
                m=json.loads(out.read("H7-MANIFEST.json"))
                cty=decode_zip1(prior.read(m["cty_source_path"]))[0]
                self.assertEqual(sha256(cty).hexdigest(),CTY_SHA[profile])
                self.assertEqual((m["release"],m["native_accepted"],m["drivable"]),("NO_GO",False,False))
                self.assertEqual(len(m["stock_catalog_coverage"]),23)
                self.assertEqual(set(m["controls"]),set(CONTROLS[profile]))
                for control in m["controls"].values():
                    fields={key:out.read(value["path"]) for key,value in control["fields"].items()}
                    for key,value in fields.items():
                        self.assertEqual(sha256(value).hexdigest(),control["fields"][key]["sha256"])
                    self.assertEqual([list(x) for x in trace(cty,CTY_SHA[profile],fields)],control["links"])
            with self.assertRaises(ValueError):
                build("greater" if profile=="kharkiv" else "kharkiv",src)
            with self.assertRaises(ValueError):
                build(profile,src[:-1]+bytes((src[-1]^1,)))


if __name__=="__main__":
    unittest.main()
