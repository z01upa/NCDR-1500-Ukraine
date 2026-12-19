#!/usr/bin/env python3
"""Real stock generic edge-cost control for a pair vs its compiled S10 record."""
from collections import Counter,defaultdict
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"mp0-s10"))

from s10_common_010 import ATOMS, OUTPUT, ROOT, canonical, digest, inspect, load_module, need, source_inputs
from s10_mp0_010 import arguments
from s10_readback_010 import independent,witness_rows

PIN = "fbc0f1543ab36b3fdaed0d1809a16bd030c1d4f67d37e97ce3ad758f9ca69719"
NATIVE = "f98ba9e54dfff125a949899864b5f36913cbb1bac5f0bfac0d7b353df98af3ee"


def run(src,repo,modules,output):
    proof,pages=independent(src,output)
    base=repo.resolve()/ROOT
    nv=inspect(base/"omega_absolute_006/s10_author_atoms_mf6.py",NATIVE)
    sys.path.insert(0,str(nv.parent))
    lab=load_module("_s10_cost_native_010",nv)
    eng,*_=lab.helpers(repo.resolve(),modules)
    generic=load_module("_s10_cost_generic_010",inspect(base/"omega_absolute_005/native_junction.py",PIN))
    blob,witness=(output/OUTPUT).read_bytes(),(output/ATOMS).read_bytes()
    need(digest(blob)==proof["mp0_sha256"] and digest(witness)==proof["atom_bindings_sha256"],
         "files altered between independent reads")
    shaped=defaultdict(list)
    for old,copies in witness_rows(src,blob,witness):
        for (p,e,j,d,word),donor in zip(copies,old[-1],strict=True):
            if e in pages[p].paths:
                shaped[p,e].append((j,donor[1],word))
    classes=Counter()
    domain={}
    for (p,e),parts in sorted(shaped.items()):
        page=pages[p]
        need(page.edges[e]["flags"]==0x8000 and len(parts)==2,"unqualified curve")
        values=[]
        for mode,(_,divisors,biases) in enumerate(eng.tables):
            div,bias=divisors[0],biases[0]
            need(div>0,"unknown class 0 cost table")
            cost=lambda length:max(1,((length+bias)//div)&65535)
            d=tuple(cost(word) for _,_,word in sorted(parts))
            merged=cost(page.edges[e]["length_word"])
            classes[(mode,merged-sum(d))]+=1
            values.append((d,merged))
        parts.sort()
        domain[p,e]=(parts,values)
    normalized={}
    selected={}
    for key,(parts,values) in sorted(domain.items(),key=lambda q:(len(pages[q[0][0]].raw),*q[0])):
        deltas=[m-sum(d) for d,m in values]
        tags={"all_modes_equal"} if not any(deltas) else set()
        if any(d>0 for d in deltas):
            tags.add("increase_in_one_mode")
        if any(d<0 for d in deltas):
            tags.add("decrease_in_one_mode")
        for tag in sorted(tags):
            selected.setdefault(tag,key)
        if len(selected)==3:
            break
    need(set(selected)=={"all_modes_equal","increase_in_one_mode","decrease_in_one_mode"},
         "no useful differential")
    cases={}
    for flavor,(p,e) in selected.items():
        parts,values=domain[p,e]
        if p not in normalized:
            _,_,_,_,off,size,stored=src.catalogue[p]
            old=src.wire.inflate(src.donor[off:off+stored],size)
            normalized[p]=(eng.norm(old),eng.norm(pages[p].raw))
        before,after=normalized[p]
        examples=[]
        for mode,(d,combined) in enumerate(values):
            native_before=tuple(generic.original_generic(eng,before,p,idx,mode)[0] for _,idx,_ in parts)
            native_after=generic.original_generic(eng,after,p,e,mode)[0]
            need(native_before==d and native_after==combined,"independent actual cost mismatch")
            examples.append({"mode":mode,"old_words":list(native_before),"compound_word":native_after,
                             "delta_to_old_words_sum":native_after-sum(native_before)})
        cases[flavor]={"per_site_key_fingerprint":digest(canonical([p,e])), "mode_results":examples}
    return {"release":"NO_GO","mp0_sha256":digest(blob),
            "all_curve_cost_delta_census":{f"{mode}:{delta:+d}":n for (mode,delta),n in sorted(classes.items())},
            "actual_stock_generic_controls":cases,"numbers_are_edge_projections_not_route":True,
            "checked_unmodified_stock_leaf":True,"no_routing_or_access_admitted":True}


def main():
    p=arguments(__doc__)
    a=p.parse_args()
    try:
        source=source_inputs(a.repo,a.exact_h26,a.archive,a.modules,a.candidate)
        print(canonical(run(source,a.repo,a.modules,a.output)).decode())
    except (OSError,ValueError,KeyError,IndexError) as e:
        p.exit(2,f"BLOCKED: {e}\n")


if __name__=="__main__":
    main()
