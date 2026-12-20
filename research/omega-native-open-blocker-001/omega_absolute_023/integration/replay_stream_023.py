#!/usr/bin/env python3
"""Independent executable acceptance pass on a complete private source, not a fabricated row corpus."""
import argparse, hashlib, json, os, platform, sqlite3, subprocess, sys, time, resource
from pathlib import Path
HERE=Path(__file__).resolve().parent
def run(args):
    before=time.monotonic()
    # Measure the particular CLI process, not the Python driver or concurrent subagents.
    import tempfile
    with tempfile.TemporaryFile() as out,tempfile.TemporaryFile() as err:
        p=subprocess.Popen([sys.executable,"-B",str(HERE/"map_factory_023.py"),*map(str,args)],stdout=out,stderr=err)
        _,status,r=os.wait4(p.pid,0)
        p.returncode=os.waitstatus_to_exitcode(status)
        if p.returncode:
            err.seek(0);raise RuntimeError(err.read(4000).decode())
        out.seek(0);report=json.load(out)
    return report,{"elapsed_seconds":round(time.monotonic()-before,4),"peak_rss_kib_linux":r.ru_maxrss}
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--source",type=Path,required=True);ap.add_argument("--manifest",type=Path,required=True)
    ap.add_argument("--new-dir",type=Path,required=True);ap.add_argument("--independent-road-receipt",type=Path)
    a=ap.parse_args();root=a.new_dir.resolve();root.mkdir(mode=0o700,exist_ok=False)
    src=a.source.resolve(strict=True);proofs=[];costs={}; verified=[]
    for key,bs in (("A",65537),("B",1000003)):
        st=root/(key+".SOURCE.NON_DRIVABLE")
        args=["build","--store",st,"--source",src,"--manifest",a.manifest,"--block",bs]
        first,costs["build_"+key]=run(args)
        v,costs["verify_"+key]=run(["verify","--store",st])
        if v["generation"]!=first["generation"] or not v["all_objects_rehashed"]:raise ValueError("broken reopen")
        again,costs["cached_"+key]=run(args)
        if again["rebuilt"] or again["generation"]!=first["generation"]: raise ValueError("unexpected rebuild")
        proofs.append(first);verified.append(v["manifest"])
    if proofs[0]!=proofs[1] or verified[0]!=verified[1]:raise ValueError("clean generation mismatch")
    m=verified[0];obj=m["objects"];p=root/"A.SOURCE.NON_DRIVABLE"/"objects"
    reports={k:json.loads((p/obj[k]["sha256"]).read_bytes()) for k in ("road_report","road_semantics","address_report")}
    compared=None
    if a.independent_road_receipt is not None:
        compared=reports["road_report"]==json.loads(a.independent_road_receipt.read_text(encoding="utf-8"))
        if not compared:raise ValueError("independent importer result differs")
    idx=obj["index"];assert m["release"] is False
    actual=sum(x.stat().st_size for x in p.iterdir());want=sum(row["size"] for row in {r["sha256"]:r for r in obj.values()}.values())
    if actual!=want:raise ValueError("unexpected CAS bytes")
    pub={"schema":"OMEGA023/two-clean-source-generations","status":m["status"],"platform":platform.system(),
       "python":platform.python_version(),"sqlite":sqlite3.sqlite_version,"manifest":m,"generation":proofs[0]["generation"],
       "clean_read_blocks":[65537,1000003],"byte_identical_generation_and_objects":True,
       "independent_import_receipt_equal":compared,"cached_rebuilds":[0,0],"verified_sha256_for_every_object":True,
       "exact_cas_bytes_per_clean_store":actual,"costs":costs,"reports":reports,
       "storage_scope":"CAS bytes exclude metadata, SQLite temporary storage, staging, OS overhead and private source original",
       "no_new_native_capability":True}
    print(json.dumps(pub,indent=2,ensure_ascii=False,sort_keys=True))
if __name__=="__main__":main()

