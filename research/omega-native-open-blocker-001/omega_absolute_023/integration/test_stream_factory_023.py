"""Integration entry-point regressions for actual 023 importers, cache and source store."""
import contextlib, errno, hashlib, json, multiprocessing, os, sqlite3, subprocess, sys, tempfile, unittest
from pathlib import Path
import map_factory_023 as M
from stream_store_023 import Store, canonical, digest, stream

XML=b'''<osm version="0.6"><node id="1" lon="1" lat="1"/><node id="2" lon="2" lat="2"/>
<way id="5"><nd ref="1"/><nd ref="2"/><tag k="highway" v="residential"/><tag k="oneway" v="yes"/></way>
<relation id="7"><member type="way" role="from" ref="5"/><member type="node" role="via" ref="1"/><member type="way" role="to" ref="6"/><tag k="type" v="restriction"/><tag k="restriction" v="no_right_turn"/></relation>
</osm>'''
LEG=[dict(way=5,a=2,b=1,start=1,end=900000)]
def meta(src,fmt="xml"):
    return dict(origin="urn:omega023:test",coverage="fictional control only",format=fmt,license="test fixture",
                attribution="OMEGA023",snapshot_utc=None,sha256=stream(src)[0])
def child(p,raw,m,kill=False):
    def hook(stage):
        if kill and stage=="before_active":os._exit(53)
    M.publish(p,raw,m,reserve=0,hook=hook)
class Stream023Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.dir=Path(self.tmp.name).resolve();self.s=self.dir/"lab.SOURCE.NON_DRIVABLE";self.src=self.dir/"src.osm"
        self.src.write_bytes(XML);self.m=meta(self.src)
    def build(self,**kw):
        return M.publish(self.s,self.src,self.m,reserve=0,**kw)
    def test_clean_repro_and_incremental(self):
        a=self.build(block=31,legs=LEG); b=M.publish(self.dir/"other.SOURCE.NON_DRIVABLE",self.src,self.m,reserve=0,block=4096,legs=LEG)
        self.assertEqual(a["generation"],b["generation"])
        m=M.verify(self.s)["manifest"]; self.assertFalse(m["native_map_created"])
        self.assertEqual(json.loads(Store(self.s).object(m["objects"]["route_report"]["sha256"]).read_text())["status"],"BLOCKED")
        hit=self.build(block=513,legs=LEG); self.assertEqual(hit["rebuilt"],[])
        self.assertEqual(hit["generation"],a["generation"])
        changed_query=[dict(LEG[0],a=1,b=2)]
        c=self.build(legs=changed_query);self.assertEqual(c["rebuilt"],["route"])
        self.assertEqual(c["objects"]["index"],a["objects"]["index"])
        receipt=json.loads(Store(self.s).object(a["objects"]["road_report"]["sha256"]).read_text())
        self.assertEqual((receipt["missing_refs"],receipt["incomplete_restriction_relations"]),(1,1))
    def test_diff_and_foreign_cache(self):
        a=self.build();self.src.write_bytes(XML.replace(b'<tag k="oneway" v="yes"/>',b'').replace(b'role="to" ref="6"',b'role="to" ref="5"'))
        self.m=meta(self.src);b=self.build();d=M.compare(self.s,a["generation"],b["generation"])["counts"]
        self.assertEqual(d,{"objects_tags_changed":1,"objects_lost_tag_keys":1,"ordered_refs_changed":1})
        m=M.verify(self.s)["manifest"]
        (self.s/"indexes"/m["stages"]["road"]["key"]).write_text(a["generation"]+"\n")
        self.assertEqual(self.build()["rebuilt"],["road"])
        self.assertEqual(self.build()["generation"],b["generation"])
    def test_refusals_keep_previous(self):
        a=self.build(); active=(self.s/"ACTIVE").read_bytes()
        for fmt,data in (("xml",XML[:-4]),("pbf",b"invalid PBF framing")):
            self.src.write_bytes(data)
            with self.assertRaises(Exception):M.publish(self.s,self.src,meta(self.src,fmt),reserve=0)
            self.assertEqual((self.s/"ACTIVE").read_bytes(),active)
        self.src.write_bytes(XML)
        with self.assertRaisesRegex(ValueError,"SHA-256 mismatch"):
            M.publish(self.s,self.src,dict(self.m,sha256="0"*64),reserve=0)
        with self.assertRaises(OSError) as ctx:M.publish(self.s,self.src,self.m,reserve=2**62)
        self.assertEqual(ctx.exception.errno,errno.ENOSPC)
        self.assertEqual(M.verify(self.s)["generation"],a["generation"])
    def test_crash_recover_and_parallel(self):
        a=self.build();old=a["generation"]
        self.src.write_bytes(XML.replace(b'residential',b'service'));self.m=meta(self.src)
        ctx=multiprocessing.get_context("fork"); p=ctx.Process(target=child,args=(self.s,self.src,self.m,True))
        p.start();p.join(30);self.assertEqual(p.exitcode,53)
        self.assertEqual(M.verify(self.s)["generation"],old)
        (self.s/"staging"/"foreign.keep").mkdir()
        recovered=Store(self.s).recover(True)
        self.assertEqual(len(recovered["orphan_transactions"]),1)
        self.assertIn("foreign.keep",recovered["unrecognized_preserved"])
        ps=[ctx.Process(target=child,args=(self.s,self.src,self.m)) for _ in range(2)]
        for p in ps:p.start()
        for p in ps:p.join(30);self.assertEqual(p.exitcode,0)
        self.assertNotEqual(M.verify(self.s)["generation"],old)
        self.assertEqual(len(list((self.s/"generations").iterdir())),2)
    def test_atomic_write_enospc_after_fsync(self):
        from unittest import mock
        a=self.build()
        self.src.write_bytes(XML.replace(b'residential',b'service'));self.m=meta(self.src)
        original=os.replace
        def fail(src,dest):
            if Path(dest)==self.s/"ACTIVE":raise OSError(errno.ENOSPC,"injected at atomic pointer replacement")
            return original(src,dest)
        with mock.patch("os.replace",side_effect=fail), self.assertRaises(OSError) as ctx:self.build()
        self.assertEqual(ctx.exception.errno,errno.ENOSPC)
        self.assertEqual(M.verify(self.s)["generation"],a["generation"])
        b=self.build()
        self.assertNotEqual(a["generation"],b["generation"])
    def test_detect_physical_corruption(self):
        a=self.build(); d=Store(self.s).object(a["objects"]["index"]["sha256"])
        with d.open("r+b") as f:f.write(b"!")
        with self.assertRaisesRegex(ValueError,"CAS digest/size"):M.verify(self.s)
        with self.assertRaisesRegex(ValueError,"CAS digest/size"):self.build()
    def test_source_above_both_old_limits(self):
        with self.src.open("wb") as f:
            f.write(XML[:-6])
            row=b"<!--"+b"0"*1015+b"-->\n"
            for _ in range(41_000):f.write(row)
            f.write(b"</osm>")
        self.assertGreater(self.src.stat().st_size,40_000_000)
        self.m=meta(self.src);a=self.build(block=65537)
        self.assertEqual(a["objects"]["source"],{"size":self.src.stat().st_size,"sha256":self.m["sha256"]})
        self.assertEqual(self.build(block=131071)["rebuilt"],[])
    def test_cli_end_to_end(self):
        path=self.dir/"manifest.json";path.write_bytes(canonical(self.m)); cli=[sys.executable,"-B",str(Path(M.__file__))]
        out=subprocess.run(cli+["build","--source",str(self.src),"--manifest",str(path),"--store",str(self.s)],capture_output=True,check=True)
        rec=json.loads(out.stdout);v=subprocess.check_output(cli+["verify","--store",str(self.s)])
        self.assertEqual(rec["generation"],json.loads(v)["generation"])
        self.assertEqual(subprocess.run(cli+["release-guard"],capture_output=True).returncode,3)
        self.assertEqual(len(json.loads(subprocess.check_output(cli+["profiles"]))["frozen_fictional_profiles"]),12)
if __name__=="__main__":unittest.main(verbosity=2)

