"""Eight original ZONE projections with unchanged NaviDB; post-read slice only."""
from argparse import ArgumentParser
from hashlib import file_digest,sha256
from pathlib import Path
from struct import unpack_from
from types import ModuleType
import json
import sys

from resource_coherence import (BASE,PIN_ISOS,SUBTREE,directories,helpers,need)


ZONE_LEAF_PIN="38800937dcffb48e2dd0227fea81f8fac5b9320a3d13466e7c89ea4a511a7e04"


def run(repo,modules,originals):
    need(set(originals)==PIN_ISOS.keys(),"all eight reviewed original discs required")
    import pypcode
    need(pypcode.__version__=="3.3.3","use pinned PyPcode")
    g=repo/SUBTREE
    raw=(g/"genesis_001/native_zone_modes.py").read_bytes()
    need(sha256(raw).hexdigest()==ZONE_LEAF_PIN,"unreviewed GENESIS mode ABI")
    h=helpers(repo)
    sys.modules["resource_paths"]=h
    m=ModuleType("mf004_pinned_native_zone_mode_slice")
    exec(compile(raw,"pinned-native-zone-mode-slice","exec"),vars(m))
    make, vm, orig_data = m.load(g/"one_road/s4_field_291.py",modules)
    initial=tuple(unpack_from("<I",orig_data,m.TAB-m.DATA_BASE+8*i)[0] for i in range(10))
    checked={}
    for ident,path in sorted(originals.items()):
        with path.open("rb") as f:
            need(file_digest(f,"sha256").hexdigest()==PIN_ISOS[ident],"CD_"+ident+" pin mismatch")
            total=path.stat().st_size
            ds=directories(f,h,total)
            pos,n,is_dir=ds["ZONE.CFG"]
            need(not is_dir and n<=1024,"unreviewed ZONE")
            src=h.at(f,pos,n,total)
        stem,tail=h.parse_zone(src)
        b=src[:77]
        expected=tuple(tail[i]-48 for i in m.SLOTS)
        # Directly enter the post-read block with the exact original bytes as
        # a routine fixture; do not call or substitute any file/system service.
        full,state=m.trial(make,vm,b,initial,True,m.SUCCESS_EXIT)
        pivot=b.index(32,next(i for i,c in enumerate(b) if not 0x41<=c<=0x7a)+24)
        too_short,rest=m.trial(make,vm,b[:pivot+29],initial,False,m.SHORT_EXIT)
        need(tuple(full["effective_modes"].values())==expected,
             "stock writes disagree with independently selected mode fields")
        effective=0
        missing=[]
        for k,(d,v) in enumerate(zip(initial,expected,strict=True)):
            kind=m.TYPE[k]
            need(d in (1,4) and v in (1,4),"unreviewed NaviDB mode")
            effective += stem+("Z" if v==1 else "")+"."+kind in ds
            if stem+("Z" if d==1 else "")+"."+kind not in ds:
                missing.append(kind)
        need(effective==10 and too_short["store_count"]==0,"expected stock/control projection or aperture mismatch")
        checked[ident]={"original_zone_sha256":sha256(src).hexdigest(),
                        "original_explicit_projection":full,
                        "short_prefix":too_short,
                        "effective_paths_available":effective,
                        "paths_missing_using_original_defaults":sorted(missing),
                        "actual_post_write_table_sha256":sha256(state).hexdigest(),
                        "short_prefix_default_table_sha256":sha256(rest).hexdigest()}
    pair_count=sum(1 for i,a in checked.items() for j,b in checked.items() if i!=j and
                   a["actual_post_write_table_sha256"]==b["actual_post_write_table_sha256"])
    return {"schema":"omega-mf004-stock-navidb-zone-coherence-v1","base_commit":BASE,
            "scope":"unchanged post-read mode-write block on SHA-pinned original bytes; fresh isolates",
            "native_code_unmodified":True,"system_responses_substituted":False,
            "actual_readfile_calls_in_slice":0,"provider_opened":False,"region_registration_executed":False,
            "directed_distinct_original_pairs_with_identical_native_mode_table":pair_count,
            "source_control_count":len(checked),"witnesses":checked,"release":"NO_GO"}


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("repo",type=Path)
    p.add_argument("modules",type=Path)
    p.add_argument("originals",nargs="+",metavar="ID=ISO")
    a=p.parse_args()
    items=[(k,Path(s)) for k,s in (x.split("=",1) for x in a.originals)]
    need(len(items)==len(dict(items)),"duplicate original control")
    print(json.dumps(run(a.repo,a.modules,dict(items)),indent=2,sort_keys=True))
