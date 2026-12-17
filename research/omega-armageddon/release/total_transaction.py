"""Rebuild the nine-component detached city lab; never enables an in-car map."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0,str(Path(__file__).resolve().parent))
from city_lab import digest, proven
from city_transaction import PINS, FILES, CTY, RECEIPT, compile_once
from workbench import inventory

INDEX_SHA="4f97314f3a98054b390383d7376f221aa1536fb13f62bd27073fe06a50bdb344"
RD="Search.NON_DRIVABLE.rdlogical"
SEARCH=tuple(f"Search.NON_DRIVABLE.{kind}lab" for kind in ("ct","cl","rt","rl"))
ALLOWED=FILES|{RD,*SEARCH}
BASE_INPUTS=("source","boundary","mp0","graph_receipt")


def rebuild_graph(source, expected_mp0, expected_receipt, tmp):
    from subprocess import run
    from city_lab import ROOT
    out=tmp/"primary"
    run([sys.executable,"-I","-S","-B",str(ROOT/"factory/build.py"),str(source),str(out),
         "--lab-long-s4","--lab-coincident-keys"],check=True,stdout=sys.stderr,timeout=300)
    cand=out/"Region.NON_DRIVABLE_FIXTURE.mp0lab"
    receipt=out/"LAB_REVISION.json"
    if cand.read_bytes()!=expected_mp0.read_bytes() or receipt.read_bytes()!=expected_receipt.read_bytes():
        raise ValueError("current graph compiler failed to reproduce the reviewed graph and receipt")
    return cand,receipt


def check_address(rd,search,actual,cty,ledger_sha,expected_copies=None):
    if (rd.get("source_sha256")!=PINS["source"] or rd.get("mp0_sha256")!=PINS["mp0"] or
            rd.get("cty_sha256")!=cty or rd.get("rd_sha256")!=actual[RD] or
            rd.get("rd_keys")!=2548 or rd.get("source_segments")!=39241 or rd.get("index_sha256")!=INDEX_SHA or
            rd.get("native_accepted") is not False or rd.get("release")!="NO_GO"):
        raise ValueError("RD proof not tied to exact graph and reviewed street domain")
    if (search.get("cty_sha256")!=cty or search.get("rd_sha256")!=actual[RD] or
            search.get("index_sha256")!=INDEX_SHA or
            search.get("queries")!=2548 or search.get("unique_source_segments")!=39241 or
            search.get("native_accepted") is not False or search.get("release")!="NO_GO" or
            search.get("outputs")!={k:actual[k] for k in SEARCH}):
        raise ValueError("search proof not tied to newly rebuilt RD and CTY")
    if rd.get("crosswalk_sha256")!=ledger_sha:
        raise ValueError("RD does not bind the physical crosswalk")
    if expected_copies is not None and rd.get("physical_s5")!=expected_copies:
        raise ValueError("RD physical S5 count differs from reviewed join")


def reviewed_physical_total(index, ledger):
    lookup=json.loads(index.read_bytes())["index"]
    keys=set()
    for _,_,by_name in lookup.values():
        for occurrences in by_name.values():
            for way,ordinal,_ in occurrences:
                key=way,ordinal
                if key in keys:
                    raise ValueError("ambiguous address occurrence")
                keys.add(key)
    matched=set()
    total=0
    for way,ordinal,_,_,_,_,_,physical in json.loads(ledger.read_bytes())["records"]:
        key=way,ordinal
        if key in keys:
            if key in matched or not physical:
                raise ValueError("wrong physical address occurrence identity")
            matched.add(key)
            total+=len(physical)
    if matched!=keys:
        raise ValueError("reviewed address occurrences absent from physical graph")
    return total


def address_stage(reviewed_index):
    def extend(source,mp0,ledger,tmp,out,result):
        index=tmp/"reviewed-index.json"
        shutil.copyfile(reviewed_index,index)
        if digest(index)!=INDEX_SHA:
            raise ValueError("street index revision mismatch")
        cty=digest(out/CTY)
        ledger_sha=digest(ledger)
        rd_pins=tmp/"rd-pins.json"
        rd_pins.write_text(json.dumps(dict(source=PINS["source"],mp0=PINS["mp0"],cty=cty,
                                           index=INDEX_SHA,crosswalk=ledger_sha)))
        rd_args=(source,mp0,out/CTY,index,ledger,rd_pins,out/RD)
        rd=proven("address_source/city_rd.py",*rd_args)
        if rd!=proven("address_source/city_rd.py",*rd_args,"--verify"):
            raise ValueError("RD independent readback differs")
        search_pins=tmp/"search-pins.json"
        search_pins.write_text(json.dumps(dict(index=INDEX_SHA,cty=cty,rd=digest(out/RD))))
        search_dir=tmp/"fresh-search"
        search_args=(index,out/CTY,out/RD,search_pins,search_dir)
        search=proven("address_factory/city_search.py",*search_args)
        if search!=proven("address_factory/city_search.py",*search_args,"--verify"):
            raise ValueError("search independent readback differs")
        items,dirs=inventory(search_dir)
        if dirs or set(items)!=set(SEARCH):
            raise ValueError("unexpected search output inventory")
        items[RD]=digest(out/RD)
        check_address(rd,search,items,cty,ledger_sha,reviewed_physical_total(index,ledger))
        for name in SEARCH:
            shutil.copyfile(search_dir/name,out/name)
        result["schema"]="retained-road-city-lab-transaction-v3"
        result["source_pins"]={**result["source_pins"],"index":INDEX_SHA}
        result["outputs"].update(items)
        result["blocked"]={k:v for k,v in result["blocked"].items() if k not in {"RD","CT","CL","RT","RL"}}
        result.update(rd=rd,search=search,primary_graph_rebuilt=True,
                      named_street_search_lab_only=True)
    return extend


def build(source,boundary,mp0,graph_receipt,index,out):
    paths=dict(zip(BASE_INPUTS,(source,boundary,mp0,graph_receipt),strict=True))
    if out.is_symlink() or out.exists():
        raise FileExistsError(out)
    if ({k:digest(v) for k,v in paths.items()}!=PINS or index.is_symlink() or
            not index.is_file() or digest(index)!=INDEX_SHA):
        raise ValueError("expected exact detached city primary inputs and reviewed street index")
    with TemporaryDirectory(prefix="ncdr-nine-city-") as tmp:
        a,b=(Path(tmp)/s for s in ("first","second"))
        def independent(path):
            return compile_once(paths,path,rebuild_graph=rebuild_graph,extend=address_stage(index))
        with ThreadPoolExecutor(max_workers=2) as pool:
            first,second=pool.map(independent,(a,b))
        hashes,dirs=inventory(a)
        if (first!=second or (hashes,dirs)!=inventory(b) or dirs or set(hashes)!=ALLOWED or
                {k:v for k,v in hashes.items() if k!=RECEIPT}!=first["outputs"]):
            raise ValueError("nine-resource repeat-build or inventory mismatch")
        if {k:digest(v) for k,v in paths.items()}!=PINS or digest(index)!=INDEX_SHA:
            raise ValueError("inputs changed during isolated builds")
        out.mkdir()
        for k in (*sorted(ALLOWED-{RECEIPT}),RECEIPT):
            with (a/k).open("rb") as src,(out/k).open("xb") as dst:
                shutil.copyfileobj(src,dst)
    return first


def verify(source,boundary,mp0,graph_receipt,index,out):
    observed=inventory(out)
    if set(observed[0])!=ALLOWED or observed[1]:
        raise ValueError("unexpected candidate resource inventory")
    with TemporaryDirectory() as d:
        fresh=Path(d)/"candidate"
        result=build(source,boundary,mp0,graph_receipt,index,fresh)
        if observed!=inventory(fresh) or inventory(out)!=observed:
            raise ValueError("candidate does not match freshly compiled bytes")
        return result


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("command",choices=("build","verify"))
    for name in (*BASE_INPUTS,"index","out"):
        cli.add_argument(name,type=Path)
    args=cli.parse_args()
    print(json.dumps(globals()[args.command](*(getattr(args,k) for k in (*BASE_INPUTS,"index","out"))),
                     sort_keys=True,indent=2))
