#!/usr/bin/env python3
"""Fresh process reproducibility, exact v1.1 compatibility, and store failure controls."""
from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from map_factory_021 import TREE, FINAL, LEGACY, SIZES

HERE = Path(__file__).resolve().parent
FROZEN = ("MANIFEST.json", f"stages/factory/{FINAL}")
NSEEDS = (227,719)
HOLD = "BLOCKER 001 / NO_GO"

def canonical(o):
    return (json.dumps(o,sort_keys=True,ensure_ascii=True,separators=(",",":"))+"\n").encode("ascii")

def read(f):
    return json.loads(f.read_bytes())

def need(test, why):
    if not test:
        raise AssertionError(why)

def edit(base,out,name,fn):
    shutil.copytree(base,out)
    file = out/(name+".json")
    data = read(file)
    fn(data)
    file.write_bytes(canonical(data))
    return out

def snapshot(path):
    return {f.relative_to(path).as_posix():sha256(f.read_bytes()).hexdigest()
            for f in sorted(path.rglob("*")) if f.is_file()}

class CLI:
    def __init__(self, args):
        self.args = args
    def run(self,*cmd,seed=NSEEDS[0],previous=False,rc=0,error=None):
        here = self.args.base20/TREE/"omega_absolute_020/integration" if previous else HERE
        file = here/("map_factory_020.py" if previous else "map_factory_021.py")
        argv=[sys.executable,"-B",str(file)]
        for n in ((19,18,17,16) if previous else (20,19,18,17,16)):
            argv.extend((f"--base{n}",str(getattr(self.args,f"base{n}"))))
        z = subprocess.run(argv+[str(x) for x in cmd],capture_output=True,timeout=240,
                           env={**os.environ,"PYTHONHASHSEED":str(seed)})
        need(z.returncode==rc,f"{cmd[0]} expected {rc}, got {z.returncode}: {z.stderr.decode()}")
        if error is not None:
            need(error.encode() in z.stderr and not z.stdout,f"wrong refusal path for {cmd[0]}")
        return json.loads(z.stdout) if z.stdout else None

def clean(c, out, name):
    template, _, count = name.partition("-")
    inputs = out/(name+"-inputs")
    flags = ("--parcels",count) if count else ()
    profile = c.run("seed","--template",template,"--inputs",inputs,*flags)
    roots = tuple(out/f"{name}-{s}.NON_DRIVABLE" for s in NSEEDS)
    with ThreadPoolExecutor(max_workers=2) as workers:
        pending = [workers.submit(c.run,"build","--inputs",inputs,"--store",r,seed=s)
                   for r,s in zip(roots,NSEEDS,strict=True)]
        a,b = (f.result() for f in pending)
    same = c.run("compare","--store",roots[0],"--other",roots[1],"--strict-twins")
    verify = c.run("verify","--store",roots[0])
    again = c.run("build","--inputs",inputs,"--store",roots[0])
    summary = verify["result"]
    need(profile == summary["profile"] and summary["status"] == HOLD and summary["release"] is False
         and summary["live_oem"] is False and summary["iso_created"] is False
         and summary["native_gates_promoted"] == [] and sum(same[k] for k in ("before_files","after_files")) > 0,
         "not independently verified LAB scope")
    need(a["generation"]==b["generation"]==verify["generation"]==again["generation"] and same["identical"]
         and same["identical_bytes"]>0 and not again["built"] and not again["transaction_changed"],
         "clean twins or unchanged input diverged")
    inv = snapshot(roots[0]/"generations"/a["generation"])
    need(inv==snapshot(roots[1]/"generations"/b["generation"]) and len(inv)==same["before_files"],
         "fresh held trees differ")
    receipt = dict(generation=a["generation"], snapshot_bytes=same["identical_bytes"],
                   files=len(inv), stages=a["built"], no_op_reused=len(again["reused"]),
                   source_sha256=snapshot(inputs),
                   resources={k:v["role_status"] for k,v in summary["profiles"].items()},
                   TYP={k:v["companion_typ_read_back"] for k,v in summary["profiles"].items()})
    need(all(receipt["TYP"].values()) and all(p["ZONE.CFG"] != "LAB_READ_BACK" for p in receipt["resources"].values()),
         "resource scope changed")
    if template == "scale":
        stages = roots[0]/"generations"/a["generation"]/"stages"
        queries = read(stages/"route"/"ROUTE-CONTROL-021.json")["layouts"]
        receipt.update({
            "parcels":int(count),
            "physical_s5":[v["physical_s5"] for v in summary["profiles"].values()],
            "diagnostic_route":{k:[{"status": q["status"],"stored_metric_units":q["clipped_stored_metric_units"],
                                    "rows":len(q["rows"] or ())} for q in z] for k,z in queries.items()},
            "FEA_A_B_sha256":{k:v["scene"]["wire_sha256"] for k,v in summary["profiles"].items()},
            "route_proof_sha256":summary["route_control_sha256"],
            "mixed_editions_refused":summary["mixed_editions_refused"],
            "blocked_source_records":summary["profiles"]["a"]["blocked_source_records"],
        })
        need(queries["a"][0]["rows"] and len(queries["a"][0]["rows"])==len(queries["b"][0]["rows"])
             and not queries["a"][1]["rows"] and not queries["b"][1]["rows"],
             "expected asymmetric route control changed")
    else:
        old = out/f"{name}-v11.NON_DRIVABLE"
        control = c.run("build","--inputs",inputs,"--store",old,previous=True,seed=NSEEDS[1])
        prior = snapshot(old/"generations"/control["generation"])
        need(set(prior)==set(inv) and sorted(k for k in inv if inv[k]!=prior[k]) == sorted(FROZEN),
             "v1.2 changed a pinned v1.1 physical or route byte")
        receipt.update(dict(v1_1_generation=control["generation"],v1_1_equal_members=len(inv)-len(FROZEN),
                            v1_1_changes=list(FROZEN)))
    return receipt,inputs,roots

def controls(c,out,profile,inputs,roots):
    store = roots[0]
    original = profile["generation"]
    cmds = []
    def read_active():
        return c.run("verify","--store",store)["generation"]
    # Single label policy change is invalid for eight identical "LAB" stems;
    # it must fail before publication, not silently choose ambiguous titles.
    bad_label = edit(inputs,out/"bad-label","graphics",
                     lambda d:d.__setitem__("label_policy","reviewed-first-word"))
    before = snapshot(store)
    c.run("build","--inputs",bad_label,"--store",store,rc=2,error="ambiguous short label")
    need(snapshot(store)==before,"invalid FEA changed current or staging")
    cmds.append("refuse_ambiguous_label")
    poor = edit(inputs,out/"address-edit","addresses",lambda d:d["address_numbers"].__setitem__("START_DOOR",22))
    c.run("build","--inputs",poor,"--store",store,"--reserve-bytes",1<<62,rc=2,error="free-space preflight")
    need(snapshot(store)==before,"reserve failure changed owned bytes")
    cmds.append("free_space_preflight_keeps_prior")
    changed = c.run("build","--inputs",poor,"--store",store)
    need(read_active()==changed["generation"]!=original,"address change did not activate new held generation")
    unchanged = c.run("build","--inputs",inputs,"--store",store)
    need(unchanged["generation"]==original and not unchanged["built"],"clean cache did not restore exact previous generation")
    cmds.append("restore_exact_prior_from_cache")
    def update_poi(d):
        d["catalogs"]=[dict(code=9170,name="EDITED FIXTURE CIVIC",pitch=[250,200],
                      primary=[["START_DOOR",1,1],["END_DOOR",2,1]],
                      secondary=[["END_DOOR",4,2],["START_DOOR",3,3]])]
    p = edit(inputs,out/"poi-edit","poi",update_poi)
    pois = c.run("build","--inputs",p,"--store",store)
    need({"mp0-a","mp0-b","fea-a","fea-b","route","overlay"} <= set(pois["reused"]) and 
         "pack-a" in pois["built"] and "pack-b" in pois["built"],
         "unrelated road/route recalculated after POI-only edit")
    restore = c.run("build","--inputs",inputs,"--store",store)
    need(restore["generation"]==original and not restore["built"],"failed immutable cached POI rollback")
    cmds.append("poi_only_keeps_both_mp0_and_route")
    # Only deliberate fault fixture in a controlled scratch store.
    stale = store/"generations"/pois["generation"]/"stages"/"pack-a"/"PDX.NON_DRIVABLE.zip1"
    stale.write_bytes(stale.read_bytes()+b"test-damage")
    c.run("build","--inputs",p,"--store",store,rc=2,error="cached file content changed")
    need(read_active()==original,"cache corruption advanced active generation")
    dry = c.run("repair-cache","--store",store)
    applied = c.run("repair-cache","--store",store,"--apply")
    need(dry["cache_references_rejected"]==applied["cache_references_rejected"] and dry["cache_references_rejected"]
         and read_active()==original and stale.read_bytes().endswith(b"test-damage"),
         "repair disturbed active generation or deleted non-current evidence")
    bad_count = len(applied["cache_references_rejected"])
    cmds.append("stale_corrupt_index_refs_removed_without_deletion")
    resumed = edit(inputs,out/"next-edit","addresses",lambda d:d["address_numbers"].__setitem__("END_DOOR",44))
    after = c.run("build","--inputs",resumed,"--store",store)
    need(read_active()==after["generation"]!=original,"clean build cannot continue after repair")
    cmds.append("different_good_generation_can_progress_after_repair")
    c.run("prune","--store",store,"--generation",after["generation"],"--apply",rc=2,error="cannot prune current")
    c.run("build","--inputs",inputs,"--store",out/"never-created.iso",rc=2,error=".NON_DRIVABLE")
    guard = c.run("release-guard",rc=3)
    need(guard["status"]==HOLD and not guard["installable_media_permitted"] and guard["new_native_gates"]==[],
         "immutable release guard changed")
    cmds.extend(("cannot_prune_current","cannot_write_iso_target","release_guard_return_3"))
    # The same store starts two independent Python processes; only one publishes.
    with ThreadPoolExecutor(max_workers=2) as workers:
        twin_store = out/"racing.NON_DRIVABLE"
        results = [workers.submit(c.run,"build","--inputs",inputs,"--store",twin_store,seed=s)
                   for s in NSEEDS]
        rows = [k.result() for k in results]
    need({q["generation"] for q in rows}=={original} and
         sorted(len(q["built"]) for q in rows)==[0,len(profile["stages"])], "parallel lock regression")
    cmds.append("same_store_parallel_build_and_reuse")
    # Kill the controlled child after Store019 wrote the owner journal and
    # BEFORE its first staged member write. No bulk/foreign file is touched.
    code = """
from pathlib import Path
import os,sys,map_factory_021 as f
ctx=f.context(*map(Path,sys.argv[1:6]))
raw,_=f.read_inputs(ctx,Path(sys.argv[6]))
def fault(phase):
    if phase=='before-member-write':
        os._exit(73)
f.build(ctx,raw,Path(sys.argv[7]),fault=fault)
"""
    crash_inputs = edit(inputs,out/"crash-edit","addresses",lambda d:d["address_numbers"].__setitem__("START_DOOR",24))
    z = subprocess.run([sys.executable,"-B","-c",code,
        *[str(getattr(c.args,f"base{n}")) for n in (20,19,18,17,16)], str(crash_inputs),str(store)],
        cwd=HERE,timeout=240,capture_output=True)
    need(z.returncode==73 and read_active()==after["generation"],"interrupted transaction advanced current")
    dry = c.run("recover","--store",store)
    applied = c.run("recover","--store",store,"--apply")
    need(len(dry["owned"])==1 and not dry["deleted"] and applied["deleted"]==dry["owned"]
         and read_active()==after["generation"],"own interrupted transaction recovery changed current")
    finished = c.run("build","--inputs",crash_inputs,"--store",store)
    need(read_active()==finished["generation"]!=after["generation"],"resume after interruption did not commit")
    cmds.append("interrupted_owned_write_recovered_and_resumed")
    return dict(checks=cmds, address_stages=changed["built"], POI_built=pois["built"], POI_reused=pois["reused"],
                stale_cache_references=bad_count,
                original_held_generation=original,resumed_generation=finished["generation"],
                active_prune_rejected=True,iso_created=False)

def main(argv=None):
    p = ArgumentParser(description=__doc__)
    for n in (20,19,18,17,16):
        p.add_argument(f"--base{n}",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--part",choices=("all","legacy","scaled"),default="all")
    a = p.parse_args(argv)
    for n in (20,19,18,17,16):
        opt = f"base{n}"
        setattr(a,opt,getattr(a,opt).resolve(strict=True))
    a.out = a.out.resolve()
    a.out.mkdir(mode=0o700)
    cli = CLI(a)
    receipt = dict(schema="omega021-v1.2-lab-two-clean-processes", status=HOLD,
                   independent_hash_seeds=list(NSEEDS),profiles={},checks=None,
                   native_acceptance=False,iso_created=False)
    for n in (*LEGACY,*(f"scale-{n}" for n in SIZES)):
        is_scale = n.startswith("scale-")
        if (a.part=="legacy" and is_scale) or (a.part=="scaled" and not is_scale):
            continue
        proof,inputs,roots = clean(cli,a.out,n)
        receipt["profiles"][n] = proof
        print(f"checked {n}",file=sys.stderr,flush=True)
        if n == "scale-12":
            receipt["checks"] = controls(cli,a.out,proof,inputs,roots)
    sys.stdout.buffer.write(canonical(receipt))

if __name__ == "__main__":
    main()
