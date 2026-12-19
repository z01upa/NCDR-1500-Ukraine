import copy
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
import sys
import unittest
from hashlib import sha256

HERE=Path(__file__).parent
REPO=Path(os.getenv("OMEGA007_REPO","/tmp/mf8_base"))
RAW=b"""<?xml version="1.0"?>
<osm version="0.6"><bounds minlon="33.2000000" minlat="47.7800000" maxlon="33.6200000" maxlat="48.1500000" />
<node id="1" version="1" lon="33.3000000" lat="48.0000000"/>
<node id="2" version="1" lon="33.3000100" lat="48.0000000"/>
<node id="3" version="1" lon="33.3010000" lat="48.0000000"/>
<node id="4" version="1" lon="33.3010001" lat="48.0000000"/>
<node id="5" version="1" lon="33.3000000" lat="48.0010000"/>
<node id="6" version="1" lon="33.1000000" lat="48.0010000"/>
<node id="7" version="1" lon="33.4000000" lat="48.0010000"/>
<way id="11" version="1"><nd ref="1"/><nd ref="2"/><nd ref="3"/><tag k="highway" v="residential"/></way>
<way id="12" version="1"><nd ref="4"/><nd ref="5"/><nd ref="6"/><tag k="highway" v="residential"/></way>
<way id="13" version="1"><nd ref="5"/><nd ref="7"/><tag k="highway" v="service"/></way>
<way id="14" version="1"><nd ref="1"/><nd ref="6"/><tag k="highway" v="footway"/></way>
</osm>
"""


class Capsule(unittest.TestCase):
    def setUp(self):
        t=TemporaryDirectory();self.addCleanup(t.cleanup);self.base=Path(t.name)
        self.source=self.base/"fixture.xml";self.source.write_bytes(RAW)
        self.config=self.base/"config"
        self.cfg=dict(schema="omega006-lab-region-config-v1",profile="osm-straight-mp0-detached",
                      region="TEST-RECTANGLE",source_sha256=sha256(RAW).hexdigest(),
                      bbox_e7=[332000000,477800000,336200000,481500000],parcel_budget=8000,pdx=None)
        self.config.write_text(json.dumps(self.cfg))
        self.one=self.base/"a.NON_DRIVABLE";self.two=self.base/"b.NON_DRIVABLE"

    def invoke(self,action,folder,second=None):
        argv=[sys.executable,"-B",str(HERE/"large_mp0_008.py"),action,"--repo",str(REPO),
              "--config",str(self.config),"--osm",str(self.source),"--output",str(folder)]
        if second is not None:
            argv.extend(("--second",str(second)))
        return subprocess.run(argv,capture_output=True)

    def run_pair(self):
        for a in (self.one,self.two):
            r=self.invoke("build",a);self.assertEqual(r.returncode,0,r.stderr)

    def test_two_builds_census(self):
        self.run_pair()
        r=self.invoke("verify",self.one,self.two);self.assertEqual(r.returncode,0,r.stderr)
        j=json.loads(r.stdout)
        self.assertTrue(j["byte_identical_clean_capsules"])
        self.assertEqual(j["physical"]["logical_edges"],2)
        self.assertEqual(j["physical"]["min_word"],2)
        self.assertEqual(j["graph"]["excluded"],{"ambiguous_quantization":2,"outside_bbox":1})
        self.assertEqual(j["graph"]["degree1_created_by_local_quarantine"],2)
        self.assertEqual(j["graph"]["degree1_at_boundary_incidence"],1)

    def test_pin_mismatch_no_output(self):
        self.source.write_bytes(RAW+b" ")
        r=self.invoke("build",self.one)
        self.assertEqual(r.returncode,2);self.assertIn(b"SHA-256",r.stderr);self.assertFalse(self.one.exists())

    def test_declared_bbox_mismatch(self):
        self.cfg["bbox_e7"][0]+=1;self.config.write_text(json.dumps(self.cfg))
        r=self.invoke("build",self.one)
        self.assertEqual(r.returncode,2);self.assertIn(b"bbox differs",r.stderr);self.assertFalse(self.one.exists())

    def test_fresh_output_and_distinct_runs(self):
        self.run_pair()
        r=self.invoke("build",self.one);self.assertEqual(r.returncode,2);self.assertIn(b"refuse to replace",r.stderr)
        r=self.invoke("verify",self.one,self.one);self.assertEqual(r.returncode,2);self.assertIn(b"distinct",r.stderr)

    def test_rehashed_false_topology(self):
        self.run_pair()
        rows=self.two/"private/rows-000.json"
        items=json.loads(rows.read_bytes())
        items[0]["way"]+=99
        b=json.dumps(items,sort_keys=True,separators=(",",":")).encode()+b"\n";rows.write_bytes(b)
        manifest=self.two/"CAPSULE.json"
        m=json.loads(manifest.read_bytes())
        m["artifacts"]["private/rows-000.json"]={"sha256":sha256(b).hexdigest(),"bytes":len(b)}
        manifest.write_text(json.dumps(m))
        self.assertNotEqual(self.invoke("verify",self.one,self.two).returncode,0)

    def test_rehashed_true_live_claim_rejected(self):
        self.run_pair()
        receipt=self.two/"METRIC-WITNESS.json"
        r=json.loads(receipt.read_bytes())
        r["native_accepted"]=True
        b=json.dumps(r).encode();receipt.write_bytes(b)
        manifest=self.two/"CAPSULE.json"
        m=json.loads(manifest.read_bytes())
        m["artifacts"][receipt.name]={"sha256":sha256(b).hexdigest(),"bytes":len(b)}
        manifest.write_text(json.dumps(m))
        run=self.invoke("verify",self.one,self.two)
        self.assertEqual(run.returncode,2);self.assertIn(b"invalid disabled metric witness",run.stderr)

    def test_symlink_rejected(self):
        self.run_pair()
        (self.two/"private/link").symlink_to(self.one)
        r=self.invoke("verify",self.one,self.two);self.assertEqual(r.returncode,2);self.assertIn(b"symlinks",r.stderr)


if __name__=="__main__":
    unittest.main()
