from hashlib import sha256
import copy
from pathlib import Path
import json
import unittest
from pdx_be_writer import emit
from pdx_inspect import inflate, inspect

SOURCE=Path(__file__).with_name("BE_PDX_RESEARCH_INPUT.json")

class Candidate(unittest.TestCase):
    def setUp(self):
        self.doc=json.loads(SOURCE.read_text())
    def check_rejected(self,fn):
        d=copy.deepcopy(self.doc);fn(d)
        with self.assertRaises(ValueError):
            emit(d)
    def test_exact_known_readback(self):
        encoded=emit(self.doc)
        self.assertEqual(sha256(encoded).hexdigest(),"7ff368377f4913bcc1b94ce16f72d658787bb8e82bdc62d8cbeef0fdb8e77fb0")
        data,meta=inflate(encoded);j=inspect(data)
        self.assertEqual(j["primary"]["rows"],4)
        self.assertEqual(j["secondary"]["matched_primary_rows"],4)
        self.assertEqual(j["primary"]["key_mismatches"],0)
        self.assertEqual(j["secondary"]["key_mismatches"],0)
        self.assertEqual(meta["pages"],1)
    def test_permuted_input_is_canonical(self):
        transformed=copy.deepcopy(self.doc)
        transformed["categories"].reverse()
        for c in transformed["categories"]:
            c["points"].reverse()
        self.assertEqual(emit(transformed),emit(self.doc))
    def test_independent_multi_page_and_duplicate_points(self):
        c=self.doc["categories"][0]
        c["points"]=[dict(c["points"][0],name=f"SYNTHETIC ENTRY {i:04d}") for i in range(180)]
        c["points"].append(c["points"][3])
        data,header=inflate(emit(self.doc))
        j=inspect(data)
        self.assertEqual(j["primary"]["rows"],184)
        self.assertEqual(j["secondary"]["matched_primary_rows"],184)
        self.assertGreater(header["pages"],1)
    def test_reject_cross_category_duplicate(self):
        self.check_rejected(lambda d:d["categories"][0].update(id=d["categories"][1]["id"]))
    def test_reject_unknown_and_out_of_bounds_fields(self):
        for key,value in [("x",1000),("city_key",-1),("city","Ї"),("phone","1"*20),("name","P"*36),
                          ("opaque_tail",[0,1]),("address","a\0b")]:
            with self.subTest(key=key):
                self.check_rejected(lambda d:d["categories"][0]["points"][0].update({key:value}))
        self.check_rejected(lambda d:d["categories"][0]["points"][0].pop("opaque_tail"))
    def test_reject_production_claim_and_grid_overflow(self):
        self.check_rejected(lambda d:d.update(profile="PRODUCTION"))
        self.check_rejected(lambda d:d.update(bounds=[0,0,90000,90000],categories=[
            dict(d["categories"][0],grid_step=[1,1])]))

if __name__=="__main__": unittest.main()
