"""Read pinned editions; emit aggregate STT +60 comparisons without OEM rows."""
from collections import Counter, defaultdict
from hashlib import file_digest
from itertools import groupby
import json
from pathlib import Path
from struct import unpack_from
import sys

from audit_original_headers import ISOS, directory, entry, need, read, resource


def edition(identifier,path):
    with Path(path).open("rb") as f:
        need(file_digest(f,"sha256").hexdigest()==ISOS[identifier],"wrong original image")
        pvd=read(f,32768,2048)
        db=directory(f,directory(f,entry(pvd[156:]))["DB"])
        typ={n.rsplit(".",1)[-1]:ext for n,ext in db.items()}
        src={k:resource(f,typ[k],True)[0] for k in ("CTY","CNY","STT")}
    stt=src["STT"]; cny=src["CNY"]; cty=src["CTY"]
    rows=[stt[i:i+114] for i in range(94,len(stt),114)]
    need(len(stt)==94+114*len(rows) and len(rows)==unpack_from("<I",stt,86)[0],"STT size")
    labels=[r[24:60].split(b"\0",1)[0] for r in rows]
    words=[unpack_from("<H",r,60)[0] for r in rows]
    need(all(labels) and len(set(labels))==len(labels),"STT label ambiguities")
    runs=[(k,tuple(label for label,_ in items)) for k,items in groupby(zip(labels,words,strict=True),lambda x:x[1])]
    need([i for i,_ in runs]==list(range(len(runs))),"STT macro groups not one dense run each")
    demand=[unpack_from("<HH",cny,i) for i in range(94,len(cny),174)]
    need(all(a==i and b<len(rows) for i,(a,b) in enumerate(demand)),"CNY shape/reference")
    bounds=defaultdict(list)
    for i in range(94,len(cty),178):
        parent=unpack_from("<I",cty,i+4)[0]
        need(parent<len(demand),"CTY parent")
        coords=unpack_from("<4i",cty,i+18)
        bounds[words[demand[parent][1]]].append(coords)
    modes={
        "westernmost":lambda k:min(x[0] for x in bounds[k]),
        "southernmost":lambda k:min(x[1] for x in bounds[k]),
        "first_city_x":lambda k:bounds[k][0][0],
        "alphabet_first_stt":lambda k:runs[k][1][0],
        "alphabet_minimum_stt":lambda k:min(runs[k][1]),
    }
    stats={"stt_rows":len(rows),"upper_runs":len(runs),"max_code":max(words),
           "nonzero_high_bytes":sum(i>=256 for i in words),
           "order_model_ordinal_errors":{mode:sum(i!=k for i,k in enumerate(sorted(range(len(runs)),key=key)))
                                          for mode,key in modes.items()}}
    return dict(zip(labels,words,strict=True)),[x for _,x in runs],stats


def held_out(train,test):
    # Link labels co-occurring in one training run, with no assigned geographic names.
    # No label from the held-out edition participates in forming components.
    root={}
    def find(k):
        root.setdefault(k,k)
        while root[k]!=k:
            root[k]=root[root[k]]
            k=root[k]
        return k
    for _,runs,_ in train:
        for group in runs:
            first=find(group[0])
            for label in group[1:]:
                other=find(label)
                if other!=first: root[other]=first
    order=[]
    unknown=0
    mixed=0
    known_rows=0
    preserved_pairs=0
    violated_pairs=0
    for g in test[1]:
        members=[x for x in g if x in root]
        known_rows+=len(members)
        f=Counter(find(x) for x in members)
        if not f: unknown+=1
        if len(f)>1: mixed+=1
        order.append(next(iter(f)) if len(f)==1 else None)
        preserved_pairs+=sum(n*(n-1)//2 for n in f.values())
        violated_pairs+=len(members)*(len(members)-1)//2-sum(n*(n-1)//2 for n in f.values())
    splits=sum(n-1 for n in Counter(x for x in order if x is not None).values())
    shared={k for k in order if k is not None}
    target=tuple(x for x in order if x is not None)
    compatible_order=sum(tuple(dict.fromkeys(find(g[0]) for g in r if find(g[0]) in shared))==target for _,r,_ in train)
    # Falsify a portable numeric-code dictionary by deriving a modal value on seven.
    peers=defaultdict(Counter)
    for labels,_,_ in train:
        for label,code in labels.items():
            peers[label][code]+=1
    numeric_tested=numeric_errors=0
    for label,code in test[0].items():
        if label not in peers: continue
        predicted=min(peers[label],key=lambda x:(-peers[label][x],x))
        numeric_tested+=1
        numeric_errors+=predicted!=code
    return {"held_out_known_labels":known_rows,"unseen_runs":unknown,"mixed_runs":mixed,
            "split_components":splits,"co_member_pairs":preserved_pairs,"cross_component_pairs":violated_pairs,
            "matching_training_orders_on_shared_groups":compatible_order,
            "modal_code_rows_tested":numeric_tested,"modal_code_errors":numeric_errors}


def main():
    inputs=dict(x.split("=",1) for x in sys.argv[1:])
    need(len(sys.argv)==9 and set(inputs)==set(ISOS),"eight ID=/path arguments required")
    ds={i:edition(i,inputs[i]) for i in sorted(inputs)}
    shifts=defaultdict(set)
    for labels,_,_ in ds.values():
        for label,code in labels.items(): shifts[label].add(code)
    print(json.dumps({"regional":{i:d[2] for i,d in ds.items()},
                      "distinct_stt_labels":len(shifts),
                      "same_label_different_code":sum(len(v)>1 for v in shifts.values()),
                      "leave_one_out":{i:held_out([d for j,d in ds.items() if j!=i],test)
                                       for i,test in ds.items()}},indent=2,sort_keys=True))


if __name__=="__main__":
    main()
