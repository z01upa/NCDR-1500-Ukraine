"""Integration tests for source staging and refusal; no synthesized PE or SDK."""
import hashlib, json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
from provider_sdk_inputs_022 import SOURCES, inspect_sources, lane, ordinary_obj, stage

BASE = Path(os.environ["OMEGA022_BASE"])
CLI = Path(__file__).with_name("provider_sdk_inputs_022.py")
def invoke(*args):
    return subprocess.run([sys.executable,"-B",str(CLI),"--base",str(BASE),*map(str,args)],
                          capture_output=True,timeout=20)
class Project(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.src=self.root/"client"
        self.assertEqual(invoke("stage",self.src).returncode,0)
    def test_exact_closed_source_set(self):
        files=inspect_sources(BASE)
        self.assertEqual(len(files),7)
        r=json.loads((self.src/"SDK-INPUTS-022.json").read_text())
        self.assertEqual(len(r["compile_units"]),4); self.assertFalse(r["executed"])
        self.assertEqual(set(p.name for p in self.src.iterdir()),set(files)|{"SDK-INPUTS-022.json"})
        for k,v in files.items(): self.assertEqual((self.src/k).read_bytes(),v)
        self.assertNotIn("windows.h",files)
    def test_clean_stage_reproducible(self):
        second=self.root/"second"; self.assertEqual(invoke("stage",second).returncode,0)
        for p in self.src.iterdir():self.assertEqual(p.read_bytes(),(second/p.name).read_bytes())
    def test_no_overwrite(self):
        f=self.src/"provider_capture_019.c"; f.write_bytes(b"operator changes")
        self.assertNotEqual(invoke("stage",self.src).returncode,0)
        self.assertEqual(f.read_bytes(),b"operator changes")
    def test_changed_source_fails_before_object_check(self):
        (self.src/"provider_capture_019.c").write_bytes(b"different")
        q=invoke("products","--source",self.src,"--objects",self.root,"--exe",sys.executable)
        self.assertNotEqual(q.returncode,0); self.assertIn(b"source not identical",q.stderr)
    def test_missing_target_products_held(self):
        q=invoke("products","--source",self.src,"--objects",self.root,"--exe",sys.executable)
        self.assertNotEqual(q.returncode,0)
        self.assertIn(b"HOLD",q.stderr)
    def test_staged_portable_code_works_but_host_object_rejected(self):
        # Exercise the actual three portable compilation units after relocating
        # them. The fourth includes OEM windows.h and is deliberately NOT compiled.
        host=lane(BASE,21)/"provider_rom_host_021.c"; exe=self.root/"host"
        staged=sorted(self.src/k for k in SOURCES if k.endswith(".c") and "probe_wince" not in k)
        subprocess.run(["cc","-std=c89","-pedantic","-Wall","-Werror","-O2","-I",str(self.src),
                        str(host),*map(str,staged),"-o",str(exe)],check=True)
        obs=subprocess.check_output([str(exe),"ok"])
        self.assertEqual(len(obs),17892)
        source=bytes((37*i+i//251+11)%256 for i in range(6663))
        self.assertEqual(obs[4564:4564+6663],source)
        self.assertEqual(obs[4564+6663:4564+2*6663],source)
        bad=subprocess.check_output([str(exe),"extra-byte"])
        self.assertEqual(bad[4564:4564+2*6663], bytes(2*6663))
        obj=self.root/"non-target.obj"
        subprocess.run(["cc","-c",str(staged[0]),"-o",str(obj)],check=True)
        with self.assertRaises(ValueError):ordinary_obj(obj.read_bytes())
if __name__=="__main__": unittest.main(verbosity=2)
