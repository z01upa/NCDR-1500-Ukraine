#!/usr/bin/env python3
"""Independent CLI regression. Output is a public digest receipt, never map bytes."""
from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys

HERE=Path(__file__).resolve().parent

def encode(x):
    return (json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")

def read(path):
    return json.loads(path.read_bytes())

def inventory(path):
    return {p.relative_to(path).as_posix():sha256(p.read_bytes()).hexdigest()
            for p in sorted(path.rglob("*")) if p.is_file()}

def amend(p, name, action):
    q=p/(name+".json")
    data=read(q)
    action(data)
    q.write_bytes(encode(data))

def require(v,msg):
    if not v: raise ValueError(msg)

def main():
    ap=ArgumentParser(description=__doc__)
    for k in ("base18","base17","base16","out"):
        ap.add_argument("--"+k,required=True,type=Path)
    args=ap.parse_args()
    assert args.out.is_absolute() and args.out.parent.is_dir()
    args.out.mkdir(mode=0o700)
    class Prefix:
        def __call__(self,*argv,seed=271,rc=0,stderr=None):
            cmd=[sys.executable,"-B",str(HERE/"map_factory_019.py")]
            for k in ("base18","base17","base16"): cmd+=["--"+k,str(getattr(args,k))]
            run=subprocess.run(cmd+[str(x) for x in argv],env={**os.environ,"PYTHONHASHSEED":str(seed)},
                               capture_output=True,timeout=120)
            if run.returncode!=rc:
                raise AssertionError(f"{argv[0]} expected rc {rc} got {run.returncode}: "+run.stderr.decode())
            if stderr is not None:
                require(stderr.encode() in run.stderr and not run.stdout,"negative branch did not prove refusal")
            return json.loads(run.stdout) if run.stdout else None
    cli=Prefix()
    fixtures={}; clean={}
    for name in ("classic","bridges","terrace"):
        data=args.out/name
        fixtures[name]=data
        profile=cli("seed","--template",name,"--inputs",data)
        roots=[args.out/f"{name}-{seed}.NON_DRIVABLE" for seed in (271,733)]
        with ThreadPoolExecutor(max_workers=2) as pool:
            af,bf=[pool.submit(cli,"build","--inputs",data,"--store",p,seed=s)
                   for p,s in zip(roots,(271,733),strict=True)]
            a,b=af.result(),bf.result()
        pair=cli("compare","--store",roots[0],"--other",roots[1],"--strict-twins")
        probe=cli("verify","--store",roots[0])["result"]
        count=9 if name=="bridges" else 11
        require(pair["identical"] and pair["identical_bytes"]>0 and len(a["built"])==len(b["built"]) and
                a["generation"]==b["generation"] and probe["profile"]==profile and
                all(p["cartographic_roles_read_back"]==count and p["companion_typ_read_back"] and
                    "ZONE.CFG" not in p["roles"] for p in probe["profiles"].values()),"role or twin proof changed")
        report=a["generation"]
        bytes_a=inventory(roots[0]/"generations"/report); bytes_b=inventory(roots[1]/"generations"/report)
        require(bytes_a==bytes_b and len(bytes_a)==pair["before_files"],"fresh trees differ")
        again=cli("build","--inputs",data,"--store",roots[0])
        require(not again["built"] and not again["transaction_changed"] and len(again["reused"])==len(a["built"]),
                "no-op rebuilt a recipe")
        clean[name]={"generation":report,"stages":len(a["built"]),"snapshot_files":len(bytes_a),
                     "snapshot_bytes":pair["identical_bytes"],"stages_on_noop":again["built"],
                     "cartographic_roles":count,"companion_typ":True,"scope":probe["status"],
                     "manifest_member_sha256":bytes_a["MANIFEST.json"],"source_inputs":inventory(data),
                     "release":False,"iso_created":False}
    def cut(name,domain,change,expected):
        p=args.out/f"edit-{name}"
        shutil.copytree(fixtures["classic"],p)
        amend(p,domain,change)
        store=args.out/"classic-271.NON_DRIVABLE"
        a=cli("build","--inputs",p,"--store",store)
        diff=cli("compare","--store",store,"--other",store,"--other-generation",clean["classic"]["generation"])
        require(len(a["built"])==expected and not diff["identical"],"causal recipe invalidation changed")
        restore=cli("build","--inputs",fixtures["classic"],"--store",store)
        require(restore["generation"]==clean["classic"]["generation"] and not restore["built"],
                "pinned generation could not be reactivated from validated cache")
        return {"built":a["built"],"reused":a["reused"],"generation":a["generation"],
                "restored_without_rebuild":True,"compare":diff}
    deltas={}
    deltas["roads"]=cut("roads","roads",lambda d:next(q for q in d["nodes"] if q[0]=="NORTH").__setitem__(3,150),19)
    deltas["addresses"]=cut("addresses","addresses",lambda d:d["claims"][0].__setitem__("number",102),17)
    deltas["poi"]=cut("poi","poi",lambda d:d["categories"][0].__setitem__("name","FICTIVE CIVIC REVISION"),5)
    deltas["graphics"]=cut("graphics","graphics",lambda d:d.__setitem__("label_policy","reviewed-first-word"),6)
    active=args.out/"classic-271.NON_DRIVABLE"
    before=inventory(active)
    disallowed=args.out/"wrong-side"
    shutil.copytree(fixtures["classic"],disallowed)
    amend(disallowed,"addresses",lambda d:d["claims"][0].__setitem__("side",1))
    cli("build","--inputs",disallowed,"--store",active,rc=2,stderr="refused:")
    require(inventory(active)==before,"wrong side modified old store")
    cli("build","--inputs",args.out/"edit-roads","--store",args.out/"classic-733.NON_DRIVABLE",
        "--reserve-bytes",1<<62,rc=2,stderr="free-space preflight")
    require(cli("verify","--store",args.out/"classic-733.NON_DRIVABLE")["generation"]==
            clean["classic"]["generation"],"space fail advanced an active snapshot")
    legacy_negative=args.out/"switchback"
    cli("seed","--template","switchback","--inputs",legacy_negative)
    cli("build","--inputs",legacy_negative,"--store",active,rc=2,stderr="no reviewed stable label anchor")
    require(inventory(active)==before,"blocked fixture replaced prior verified generation")
    fresh=args.out/"parallel.NON_DRIVABLE"
    with ThreadPoolExecutor(max_workers=2) as pool:
        f=[pool.submit(cli,"build","--inputs",fixtures["bridges"],"--store",fresh,seed=s)
            for s in (173,947)]
        outcomes=[x.result() for x in f]
    require({v["generation"] for v in outcomes}=={clean["bridges"]["generation"]} and
            sorted(len(v["built"]) for v in outcomes)==[0,11],"parallel initial commit not serialized")
    stale=deltas["poi"]["generation"]
    cli("prune","--store",active,"--generation",stale,rc=0)
    cli("verify","--store",active,"--generation",stale)
    pruned=cli("prune","--store",active,"--generation",stale,"--apply")
    require(pruned["pruned"] and not (active/"generations"/stale).exists() and
            cli("verify","--store",active)["generation"]==clean["classic"]["generation"],"inactive prune failed")
    cli("prune","--store",active,"--generation",clean["classic"]["generation"],"--apply",
        rc=2,stderr="cannot prune current")
    media=args.out/"refused.iso"
    cli("build","--inputs",fixtures["classic"],"--store",media,rc=2,stderr="NON_DRIVABLE")
    require(not media.exists(),"an installable path was created")
    guard=cli("release-guard",rc=3)
    require(guard["new_native_gates"]==[] and guard["installable_media_permitted"] is False,"release guard changed")
    obj={"schema":"omega019-independent-map-factory-v1-lab-replay","version":"1.0.0-LAB",
         "base18":"d5d0c757b608987c272a46f439a170fe76117e85","status":"BLOCKER 001 / NO_GO",
         "fresh_clean_process_seeds":[271,733],"clean_templates":clean,"selective_classic_changes":deltas,
         "same_store_parallel":{"processes":2,"fresh":True,"one_build_one_reuse":True},
         "negative":{"low_space_kept_current":True,"wrong_address_side_kept_current":True,
                     "switchback3_missing_stable_fea_label_anchor_kept_current":True,
                     "installable_target_rejected":True,"active_prune_rejected":True},
         "inactive_prune":{"removed":pruned["candidate"],"current_preserved":True},
         "new_native_gates":[],"physical_acceptance":False,"iso_created":False}
    sys.stdout.buffer.write(encode(obj))

if __name__=="__main__":
    main()
