"""Exact disabled-capsule negatives, no mutation of the user's artifacts."""
import argparse
from pathlib import Path
from shutil import copytree
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

import resource_chain_009 as c


def replacement(repo,mf002):
    # Import only the pinned 006 host formatter, not native data generators.
    c.anchors(repo)
    _,_,mp,writer=c.load(repo,True)
    old_metadata,*_=mp.archive_inputs(mf002)
    with ZipFile(mf002) as z:
        old_mp0=z.read(mp.ZIP_ROOT+old_metadata["resources"]["MP0"]["file"])
        base_fea=z.read(mp.ZIP_ROOT+old_metadata["resources"]["FEA"]["file"])
    comparison_fea=writer.lift_fea(base_fea)
    c.need(c.h(old_mp0)==c.STALE and c.h(comparison_fea)=="eecf41157a40f9e2d410ba57b5536fbf913c31feaa1f75dd2234fd52db9710f8",
           "unexpected prior offline alternatives")
    return old_mp0,comparison_fea


def replace_lab_capsule(root,role,raw):
    """Make internally rehashed false external claim; never called by the builder."""
    path=c.held_name(role)
    (root/path).write_bytes(raw)
    l=root/c.LEDGER
    doc=c.obj(l.read_bytes())
    ref=c.ref(path,raw)
    entry=doc["roles"][role]
    entry["artifact"]=ref
    del entry["dependency_scope_sha256"]
    entry["dependency_scope_sha256"]=c.h(c.canon((c.GRAPH,c.SOURCE,role,entry)))
    doc["layout_inventory"]=[ref if f["path"]==path else f for f in doc["layout_inventory"]]
    doc["held_bytes"]=sum(r["artifact"]["bytes"] for r in doc["roles"].values() if r["artifact"])
    if role=="FEA":
        doc["selected_fea"]["sha256"]=ref["sha256"]
    del doc["same_transaction_sha256"]
    doc["same_transaction_sha256"]=c.h(c.canon(doc))
    l.write_bytes(c.pretty(doc))


def invocation(repo,h26_zip,mf002_zip,output,second=None):
    p=[sys.executable,"-B",str(Path(c.__file__).resolve()),"verify","--repo",str(repo),
       "--h26-zip",str(h26_zip),"--mf002-zip",str(mf002_zip),"--output",str(output)]
    if second is not None:
        p+=["--second",str(second)]
    x=subprocess.run(p,capture_output=True,check=False,timeout=60)
    c.need(x.returncode==2 and not x.stdout and x.stderr.startswith(b"BLOCKED (NO_GO): "),
           "negative promoted or failed unexpectedly")
    return x.stderr.decode("utf-8").strip()


def run(repo,h26_zip,mf002_zip,good):
    old_mp0, comparison_fea=replacement(repo,mf002_zip)
    active=(good/c.held_name("MP0")).read_bytes()
    c.need(c.h(active)==c.GRAPH and active[:64]==old_mp0[:64] and active[69:]==old_mp0[69:],
           "old graph's body deliberately must match")
    report={}
    with TemporaryDirectory(prefix="omega009-resource-negatives-") as tmp:
        for k,role,raw,msg in (
            ("older_same_body_mp0","MP0",old_mp0,"exact MP0 lineage"),
            ("older_same_graph_fea","FEA",comparison_fea,"wrong FEA variant"),
        ):
            p=Path(tmp)/(k+".NON_DRIVABLE")
            copytree(good,p)
            replace_lab_capsule(p,role,raw)
            why=invocation(repo,h26_zip,mf002_zip,p)
            c.need(msg in why,"negative failed for the wrong reason")
            report[k]={"substitute_sha256":c.h(raw),"reason":why,"outer_receipt_rehashed":True}
        h=Path(tmp)/"SHARD.NON_DRIVABLE"
        copytree(good,h)
        target=h/"private/S5-KEYS-000.NON_DRIVABLE.jsonl"
        src=target.read_bytes()
        lines=src.splitlines()
        row=c.obj(lines[0]); row["copies"][0][0]^=1
        lines[0]=c.canon(row)
        altered=b"\n".join(lines)+b"\n"
        target.write_bytes(altered)
        raw=(h/c.LEDGER).read_bytes()
        a=c.obj(raw)
        new=c.ref("private/"+target.name,altered)
        a["layout_inventory"]=[new if v["path"]==new["path"] else v for v in a["layout_inventory"]]
        sh=a["source_and_physical_s5_scope"]["private_shards"]
        sh[0]=dict(new,rows=sh[0]["rows"])
        del a["same_transaction_sha256"]
        a["same_transaction_sha256"]=c.h(c.canon(a))
        (h/c.LEDGER).write_bytes(c.pretty(a))
        why=invocation(repo,h26_zip,mf002_zip,h)
        c.need("does not reproduce" in why,"rehashed shard failed for unrelated reason")
        report["rehashed_wrong_physical_key"]={"changed_sha256":c.h(altered),"reason":why,
                                               "outer_receipt_rehashed":True}
    why=invocation(repo,h26_zip,mf002_zip,good,good)
    c.need("unaliased" in why,"same output must not count as a repeat")
    report["same_tree_as_both_builds"]={"reason":why}
    return {"schema":"omega009-exact-chain-negative-v1","graph_mp0_sha256":c.GRAPH,
            "original_was_unchanged":True,"created_production_media":False,"release":"NO_GO","controls":report}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("repo","h26-zip","mf002-zip","good"):
        p.add_argument("--"+k,type=Path,required=True)
    sys.stdout.buffer.write(c.pretty(run(**vars(p.parse_args()))))
