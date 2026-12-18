"""GENESIS Gate 1: untouched optical-directory and path-local resource coverage.

Read-only original ISO images (caller-owned), standard library only. No files
removed, no production service responses substituted, no runtime-open claim.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

PINS = {
    "7178":"6018955b273fb83966e38937f7b5eb84c37072b5e16fb21f62c5335774800811",
    "7182":"7e12d7e15ea10bcd82391eb4367f0e6a9861cdc200557c8d80fa099fdae83a28",
    "7183":"f905ec9bbb96dd6c8d7701d394aadc180f04604a5f1c801d976229387fccbbb6",
    "7184":"0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd",
    "7185":"ac013b7717698b96147b6c339ef7d75ae61738be0d366a5bd9baf5f8f22ab119",
    "7186":"58859ac41d4668cc5bb93cbe007881f3ac2bc1a11177ce8f52648c0ce64a996c",
    "7187":"9618e4f43a4954a69084075e26429bf5aa999b77c40b3c4ad1a0dd970683e2e7",
    "7188":"295d5c512eaba4dc8650abe24077bb3281fa0c15d7fd9ddb8f9d7ffa3d5263fb",
}
NR = {
    0:"RD", 1:"STT", 2:"CNY", 3:"CTY", 6:"AFF", 7:"TYP", 8:"PTP", 15:"FEA",
    18:"ASC",19:"CL",20:"CT",21:"RL",22:"RT",23:"IL",24:"IOF",26:"PDX",
    27:"PTI",28:"ABC",32:"MP0",40:"MG1",41:"MG2",42:"MG3",
}
NDB = {"ABC": (0, "11B1038"), "CL": (3,"11B19EC"), "CT": (2,"11B357E"),
       "IOF": (8,"11BA47A"), "IL": (7,"11BA5DC"), "PDX": (9,"11BAA84"),
       "RL": (6,"11BF60C"), "RT": (5,"11C003A")}
H26 = {"MP0","FEA","CT","CL","CTY","RD","RL","RT"}
PREDICATES = {
    # Each restriction applies to just the observed branch, never the whole product.
    "zone_for_set_config": ("ZONE.CFG",),
    "rm_abc_probe_when_reached": ("ZONE.CFG","ABC"),
    "level_zero_catalogue_when_selected": ("ZONE.CFG","MP0"),
    "graph_mg1_when_selected": ("ZONE.CFG","MG1"),
    "graph_mg2_when_selected": ("ZONE.CFG","MG2"),
    "graph_mg3_when_selected": ("ZONE.CFG","MG3"),
    "atlas_slot_15_when_selected": ("ZONE.CFG","FEA"),
    "city_tree_and_list_open": ("ZONE.CFG","CT","CL"),
    "road_tree_and_list_open": ("ZONE.CFG","RT","RL"),
}
BLK = 2048

def need(p,why):
    if not p:
        raise ValueError(why)

def both(b,p,width):
    a=int.from_bytes(b[p:p+width],"little")
    z=int.from_bytes(b[p+width:p+2*width],"big")
    need(p+2*width<=len(b) and a==z,"ISO endian replicas")
    return a

def at(f,o,n,total):
    need(0<=o<=total and 0<=n<=total-o,"out-of-bounds ISO extent")
    f.seek(o); b=f.read(n)
    need(len(b)==n,"short ISO extent")
    return b

def directory_record(r,total):
    need(len(r)>=34 and r[0]==len(r) and r[32]+33<=len(r),"bad directory record")
    o=BLK*both(r,2,4); n=both(r,10,4)
    need(o+n<=total,"directory record extent")
    need(r[1]==0 and not r[25]&128 and r[26]==r[27]==0,"unreviewed layout")
    return r[33:33+r[32]], (o,n,bool(r[25]&2))

def directory(f,loc,total,enc):
    o,n,d=loc
    need(d and 0<n<=1024*1024,"bounded directory")
    b=at(f,o,n,total); i=0; out={}
    while i<n:
        size=b[i]
        if not size:
            i=(i//BLK+1)*BLK
            continue
        need(i+size<=n and i//BLK==(i+size-1)//BLK,"directory record crosses a sector")
        name, e=directory_record(b[i:i+size],total); i+=size
        if name in (b"\0",b"\1"):
            continue
        stem=name.decode(enc)
        if ";" in stem:
            stem,version=stem.rsplit(";",1)
            need(version=="1","unexpected ISO filename version")
        key=stem.upper()
        need(stem.isascii() and key not in out,"non-ASCII or ambiguous path alias")
        out[key]=(stem,e)
    return out

def parse_zone(zone):
    tokens=zone.split()
    need(len(tokens)>=2 and len(tokens[-1])==50 and set(tokens[-1])<=set(b"1234"),
         "ZONE shape")
    stem=tokens[0].decode("ascii").upper()
    need(1<=len(stem)<=4 and stem.isalpha(),"ZONE region stem")
    return stem,tokens[-1]

def modeled_names(stem, modes):
    return {r:stem+("" if modes[i]==ord("4") else "Z")+"."+r for i,r in NR.items()}

def variant(f,d,total,enc):
    rec=d[156:156+d[156]]
    _,ext=directory_record(rec,total)
    root=directory(f,ext,total,enc)
    names=directory(f,root["DB"][1],total,enc)
    z=names["ZONE.CFG"][1]
    stem,modes=parse_zone(at(f,z[0],z[1],total))
    planned=modeled_names(stem,modes)
    need(set(names)==set(planned.values())|{"ZONE.CFG"} and
         all(not desc[2] for _,desc in names.values()), "unexpected DB path inventory")
    signatures={}
    for k,n in planned.items():
        start, count, _=names[n][1]
        signatures[k]="ZIP1" if at(f,start,min(count,4),total)==b"zip\1" else "DIRECT"
    mg0={stem+".MG0",stem+"Z.MG0"} & set(names)
    need(not mg0,"MG0 control unexpectedly present")
    file_shape={k:{"path_mode":modes[i]-48,"wire_envelope":signatures[k],
                   "present":True, "extent_nonzero":names[planned[k]][1][1]>0}
                for i,k in sorted(NR.items())}
    # The TOC copy was never read here, only directory presence; no optical TOC claim.
    return names,file_shape,{"planned_found":len(planned),"resource_paths":len(names),
                             "mg0_exact_and_z_alias_absent":True,
                             "mp0_present":planned["MP0"] in names,
                             "casefolded_db_names_differ":sum(k!=v[0] for k,v in names.items()),
                             "root_cdrom_toc_file_present":"CDROM.TOC" in root}
    
def view(tags):
    return {k:sorted(set(req)-tags) for k,req in PREDICATES.items()}

def audit(idno,path):
    total=path.stat().st_size
    with path.open("rb") as f:
        need(hashlib.file_digest(f,"sha256").hexdigest()==PINS[idno],"original pin mismatch")
        ds={}
        for i in range(16,64):
            d=at(f,i*BLK,BLK,total)
            need(d[1:7]==b"CD001\1","invalid descriptor")
            if d[0]==255:
                break
            if d[0] in (1,2):
                enc="ascii" if d[0]==1 else ("utf-16-be" if d[88:91] in (b"%/@",b"%/C",b"%/E") else None)
                need(enc and both(d,128,2)==BLK,"unreviewed descriptor")
                key="pvd" if d[0]==1 else "joliet"
                need(key not in ds,"multiple namespace descriptors")
                ds[key]=variant(f,d,total,enc)
        else:
            raise ValueError("no terminator")
        need("pvd" in ds,"missing PVD")
        canon,shape,_=ds["pvd"]
        same=all({k:t[1] for k,t in v[0].items()}=={k:t[1] for k,t in canon.items()} for v in ds.values())
        need(same and len({t[1][:2] for t in canon.values()})==23,
             "namespace mismatch or files share an exact extent")
        return {"sha256":PINS[idno], "image_carried_namespace_views":{k:v[2] for k,v in ds.items()},
                "namespace_aliases_share_same_extents":same,
                "physical_forms":shape,"distinct_exact_extents":23,
                "scope":"genuine optical directory and four-byte envelope observations only"}

def result(origs):
    distinct={k:audit(k,p) for k,p in origs}
    need(len(distinct)==len(origs),"duplicate original ID")
    originals_set=set(NR.values())|{"ZONE.CFG"}
    return {
        "schema":"genesis-gate1-fs-coverage-v1","release":"NO_GO","gate1_closed":False,
        "native_services_executed_here":False,"originals":distinct,
        "paths":{"pinned_stock_callsite_evidence":NDB,"path_local_named_inputs":PREDICATES},
        "filename_selection_is_not_open_proof":"MG0 absent in genuine directory; known NavigationRem filename constructor can emit it (H6).",
        "view_scope":"host-only namespace/data-availability contrast; absent in a host view is not an executed OEM error; no negative experiment modifies an image or returns a fictitious status",
        "missing_path_inputs":{
            "full_original_inventory":view(originals_set),
            "host_view_without_fea":view(originals_set-{"FEA"}),
            "host_view_without_mp0":view(originals_set-{"MP0"}),
            "host_view_without_zone":view(originals_set-{"ZONE.CFG"}),
            "host_view_without_search_pair":view(originals_set-{"CT","CL"}),
            "h26_inventory_only":view(H26)},
    }

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("originals",nargs="+",metavar="ID=ISO")
    a=p.parse_args()
    print(json.dumps(result([(k,Path(i)) for k,i in (x.split("=",1) for x in a.originals)]),
                     indent=2,sort_keys=True))
