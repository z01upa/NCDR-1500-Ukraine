"""Hold-out reproduction of logical type-26 L1/L2 transformations."""
import argparse
from collections import Counter
import json

from author_policy import type26_level_payload
from map_open import as_reader, fea, need
from taxonomy import cells, from_iso, raw_records


def reproduce(data):
    actual=[]
    for desc in fea(as_reader(data),len(data))["levels"]:
        rows=Counter()
        for i,a,z,plain,n in cells(data,desc):
            for kind,flags,sub,np,x,y,mask,pos,s,end in raw_records(plain,n):
                if kind==26:
                    rows[plain[pos:end]]+=1
        actual.append(rows)
    report=[]
    for lev in range(4):
        predicted=Counter()
        for raw,n in actual[0].items():
            v=type26_level_payload(raw,lev,confirmed_symbol=True)
            if v is not None:
                predicted[v]+=n
        need(predicted==actual[lev],"held-out logical symbol transform differs")
        report.append(sum(predicted.values()))
    return report


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--original",action="append",required=True)
    a=p.parse_args()
    results={}
    for spec in a.original:
        k,path=spec.split("=",1)
        results[k]=reproduce(from_iso(k,path))
    print(json.dumps({"release":"NO_GO","exact_record_multiset_by_level":results,
                      "scope":"vetted symbol only; not road geometry or directory layout"},
                     indent=2,sort_keys=True))
