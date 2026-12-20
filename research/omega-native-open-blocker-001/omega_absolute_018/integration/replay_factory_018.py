#!/usr/bin/env python3
"""Exercise real incremental compilation under clean processes; print receipt."""
from argparse import ArgumentParser
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from lab_build_018 import encode, parse, read,require,sha

CLI=Path(__file__).resolve().with_name("map_factory_018.py")
LAYOUTS=("a","b")
EDIT_DOMAIN={"roads":"roads","S8":"addresses","POI":"poi","graphics":"graphics","reject":"addresses"}
CUTS={
    "roads":{n+"-"+layout for layout in LAYOUTS for n in
             ("geometry","mp0","names","corners","search","pdx","fea","closure")}|
            {"route","overlay","factory"},
    "S8":{n+"-"+layout for layout in LAYOUTS for n in ("mp0","names","corners","search","pdx","fea","closure")}|
         {"route","overlay","factory"},
    "POI":{n+"-"+layout for layout in LAYOUTS for n in ("pdx","closure")}|{"factory"},
    "graphics":{n+"-"+layout for layout in LAYOUTS for n in ("fea","closure")}|{"overlay","factory"},
}


def edit(source,target,cut):
    shutil.copytree(source,target)
    file=target/(EDIT_DOMAIN[cut]+".json")
    data=parse(read(file))
    if cut=="roads":
        next(row for row in data["nodes"] if row[0]=="NORTH")[3]+=10
    elif cut=="S8":
        next(row for row in data["claims"] if row["claim"]=="WEST_EVEN")["number"]=102
    elif cut=="POI":
        next(row for row in data["sites"] if row[0]=="WEST-SHELTER")[1]="WEST CIVIC PAVILION"
    elif cut=="graphics":
        data["label_policy"]="reviewed-first-word"
    else:
        next(row for row in data["claims"] if row["claim"]=="WEST_EVEN")["side"]=1
    file.write_bytes(encode(data))


def replay(base17,base16,work,seed_a,seed_b):
    work=Path(work)
    require(type(seed_a) is type(seed_b) is int and 0<=seed_a<2**32 and 0<=seed_b<2**32
            and seed_a!=seed_b,"distinct clean seeds required")
    def run(seed,*args,ret=0):
        p=subprocess.run((sys.executable,"-B",str(CLI),"--base17",str(base17),"--base16",str(base16),
                          *map(str,args)),capture_output=True,timeout=180,check=False,
                          env={**os.environ,"PYTHONHASHSEED":str(seed)})
        require(p.returncode==ret,"unexpected CLI result: "+p.stderr.decode(errors="replace"))
        if ret==2:
            require(not p.stdout and b"refused:" in p.stderr,"failed run published stdout result")
            return p.stderr.decode("utf8").strip()
        return parse(p.stdout)
    base=work/"source"
    a,b=(work/(x+".NON_DRIVABLE") for x in "ab")
    run(seed_a,"seed","--inputs",base)
    clean_a=run(seed_a,"build","--inputs",base,"--store",a)
    clean_b=run(seed_b,"build","--inputs",base,"--store",b)
    same=run(seed_b,"compare","--store",a,"--other",b)
    require(clean_a==clean_b and set(clean_a["built"])==CUTS["roads"] and not clean_a["reused"] and
            clean_a["transaction_changed"] and clean_a["generation"]==same["generation"],
            "two independent clean outputs were not a true initial compilation")
    root=run(seed_b,"verify","--store",b)["result"]
    previous=read(a/"CURRENT.json")
    quiet=run(seed_b,"build","--inputs",base,"--store",a)
    require(not quiet["built"] and not quiet["transaction_changed"] and
            set(quiet["reused"])==CUTS["roads"] and read(a/"CURRENT.json")==previous,
            "unchanged persistent result was rebuilt or republished")
    variants={}
    for cut,expected in CUTS.items():
        c=work/("input-"+cut)
        edit(base,c,cut)
        variant=run(seed_a,"build","--inputs",c,"--store",a)
        require(set(variant["built"])==expected and set(variant["reused"])==CUTS["roads"]-expected
                and variant["previous_generation"]==same["generation"] and variant["transaction_changed"],
                "unexpected actual invalidation for "+cut)
        signed=run(seed_b,"verify","--store",a)
        out=signed["result"]
        role_changes={lay:sorted(k for k,v in p["roles"].items() if v!=root["profiles"][lay]["roles"][k])
                      for lay,p in out["profiles"].items()}
        for lay in LAYOUTS:
            roles=out["profiles"][lay]["roles"]
            old=root["profiles"][lay]["roles"]
            r0,r1=root["profiles"][lay],out["profiles"][lay]
            if cut=="roads":
                require(r0["geometry_sha256"]!=r1["geometry_sha256"] and
                        roles["MP0"]!=old["MP0"] and roles["FEA"]!=old["FEA"],"road edit did not change real geometry")
            elif cut=="S8":
                require(r0["geometry_sha256"]==r1["geometry_sha256"] and
                        roles["MP0"]!=old["MP0"] and "PDX" in role_changes[lay] and roles["FEA"]==old["FEA"] and
                        out["lab_route_and_display"]["layouts"][lay]["attested_approaches"][0][2]==102,
                        "S8 edit did not alter compiled address without geometry")
            elif cut=="POI":
                require(role_changes[lay]==["PDX"],"POI edit failed to isolate actual PDX bytes")
            elif cut=="graphics":
                require(role_changes[lay]==["FEA"] and
                        out["lab_route_and_display"]["layouts"][lay]["image_sha256"]!=
                        root["lab_route_and_display"]["layouts"][lay]["image_sha256"],
                        "label policy did not isolate FEA bytes and independent overlay")
        rollback=run(seed_b,"build","--inputs",base,"--store",a)
        require(not rollback["built"] and rollback["generation"]==same["generation"] and
                rollback["previous_generation"]==variant["generation"],
                "return to baseline did not reuse bytes across process boundary")
        variants[cut]={"edit_source":EDIT_DOMAIN[cut],"replay":variant,"actual_role_wire_changes":role_changes,
                       "restored_baseline_with_zero_compiles":True}
    bad=work/"bad"
    edit(base,bad,"reject")
    snapshots={p.name for p in (a/"generations").iterdir()}
    stable=read(a/"CURRENT.json")
    fail=run(seed_b,"build","--inputs",bad,"--store",a,ret=2)
    require(read(a/"CURRENT.json")==stable and snapshots=={p.name for p in (a/"generations").iterdir()} and
            "approached storage side" in fail and run(seed_a,"verify","--store",a)["generation"]==same["generation"],
            "causal failed-compiler test changed accepted snapshot/index")
    medium=work/"forbidden.iso"
    forbidden=run(seed_a,"build","--inputs",base,"--store",medium,ret=2)
    require(not medium.exists() and "NON_DRIVABLE" in forbidden,"putative ISO output was not fenced")
    guard=run(seed_b,"release-guard",ret=3)
    require(guard["installable_media_permitted"] is False and not guard["new_native_gates"],"release escaped NO_GO")
    return {"schema":"omega018-factory-incremental-replay-v1","status":same["status"],"clean_seeds":[seed_a,seed_b],
            "compare":same,"compiled_stage_order":clean_a["built"],"unchanged_reopened_stage_count":len(quiet["reused"]),
            "source_edits":variants,"rejected_edit":{
                "cause":fail,"return_code":2,"pointer_unchanged":True,"no_new_generation":True,
                "prior_fingerprint_verified":same["generation"]},
            "iso_output_rejected":True,"release_guard_code":3,
            "factory_receipt":root}


def main(argv=None):
    p=ArgumentParser(description=__doc__)
    p.add_argument("--base17",required=True,type=Path)
    p.add_argument("--base16",required=True,type=Path)
    p.add_argument("--seed-a",type=int,default=299)
    p.add_argument("--seed-b",type=int,default=871)
    a=p.parse_args(argv)
    try:
        with TemporaryDirectory(prefix="verified-factory018-") as d:
            receipt=replay(a.base17,a.base16,Path(d),a.seed_a,a.seed_b)
        sys.stdout.buffer.write(encode(receipt))
        return 0
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        print("refused: "+str(exc),file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
