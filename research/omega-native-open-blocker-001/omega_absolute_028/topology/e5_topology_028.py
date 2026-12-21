"""Measure the typed undirected source-graph impact of E5 withholding, not routing."""
from __future__ import annotations
import argparse
from collections import Counter
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3

PIN={
 "328b7370fed3a72b881ce81b99c2b1d6b0c9c966bd3e91a843f1f404dd80cdb2":"h26",
 "17c8c86f2f5fb3178fd892219fb5bf8ef8dbd8975d9026c06559a269bd120330":"multiregion-windows",
}

class Components:
    def __init__(self):
        self.parent={}
        self.size={}
    def root(self,x):
        if x not in self.parent:
            self.parent[x]=x
            self.size[x]=1
        while self.parent[x]!=x:
            self.parent[x]=self.parent[self.parent[x]]
            x=self.parent[x]
        return x
    def add(self,a,b):
        a,b=self.root(a),self.root(b)
        if a!=b:
            if self.size[a]<self.size[b]:
                a,b=b,a
            self.parent[b]=a
            self.size[a]+=self.size.pop(b)

def e5(x):
    q,r=divmod(x,100)
    return q+(r>50 or (r==50 and q%2==1))

def impacts(rows,limit=3000,ledger=None):
    """Contract retained graph before independently omitting each held edge."""
    retained=Components()
    held=[]
    degree=Counter()
    n=0
    for k,a,b,ax,ay,bx,by in rows:
        n+=1
        if ledger is not None:
            degree.update((a,b))
        retained.root(a);retained.root(b)
        if (e5(ax),e5(ay))==(e5(bx),e5(by)):
            held.append((k,a,b,(ax,ay)==(bx,by)))
            if len(held)>limit:
                raise ValueError("scope exceeds eligible held-edge budget")
        else:
            retained.add(a,b)
    quotient=[(k,retained.root(a),retained.root(b),exact) for k,a,b,exact in held]
    qc=Components()
    for _,a,b,_ in quotient:
        qc.add(a,b)
    members=Counter(qc.root(x) for x in qc.parent)
    touched={qc.root(a) for _,a,b,_ in quotient if a!=b}
    stats=Counter()
    checks=hashlib.sha256()
    for i,(key,a,b,exact) in enumerate(quotient):
        if a==b:
            verdict="ALTERNATE_PATH_WITHOUT_ANY_E5_HOLD"
        else:
            trial=Components()
            for j,(_,u,v,_) in enumerate(quotient):
                if j!=i:
                    trial.add(u,v)
            verdict=("ALTERNATE_PATH_REQUIRES_OTHER_E5_HOLD" if trial.root(a)==trial.root(b)
                     else "BRIDGE_IN_FULL_UNDIRECTED_SOURCE")
        stats[verdict]+=1
        if ledger is not None:
            _,src_a,src_b,_=held[i]
            receipt=dict(key=key,source_type_ids=[src_a,src_b],source_degree=[degree[src_a],degree[src_b]],
                         e7_same=exact,retained_component_sizes=[retained.size[a],retained.size[b]],
                         scope="UNDIRECTED_DIAGNOSTIC_ONLY",status=verdict,oem_permission=None)
            ledger.write(json.dumps(receipt,sort_keys=True,separators=(",",":"))+"\n")
        checks.update((json.dumps([key,exact,verdict],separators=(",",":"))+"\n").encode())
    split=sum(members[x]-1 for x in touched)
    return dict(source_segments=n,typed_nodes=len(retained.parent),e5_holds=len(held),
                identical_e7_coordinates=sum(x[-1] for x in held),
                held_dispositions=dict(sorted(stats.items())),
                retained_only_components=len(retained.size),full_source_components=len(retained.size)-split,
                components_split_by_removing_all_e5_holds=len(touched),net_additional_components=split,
                single_vertex_components_in_split_groups=sum(retained.size[x]==1 for x in qc.parent if qc.root(x) in touched),
                held_classification_sha256=checks.hexdigest(),logical_edges_deleted=0,native_permissions=0,
                scope="Counterfactual undirected graph analysis with typed OSM node IDs; no legal or OEM movement inference.")

def run(path,ledger=None):
    with path.open("rb") as f:
        sha=hashlib.file_digest(f,"sha256").hexdigest()
    if sha not in PIN:
        raise ValueError("unqualified geometry database")
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro&immutable=1",uri=True)) as db:
        meta=dict(db.execute("select k,v from meta"))
        if meta["profile"]!=PIN[sha]:
            raise ValueError("geometry scope differs from its pin")
        result=impacts(db.execute("SELECT key,a,b,ax,ay,bx,by FROM segments ORDER BY key"),ledger=ledger)
        direct=Components()
        for a,b in db.execute("SELECT a,b FROM segments"):
            direct.add(a,b)
        if len(direct.size)!=result["full_source_components"] or len(direct.parent)!=result["typed_nodes"]:
            raise ValueError("direct full-source components disagree with quotient")
        result["direct_full_source_confirmed"]=True
    return dict(result,profile=PIN[sha],geometry_sqlite_sha256=sha)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("geometry",type=Path)
    p.add_argument("--private-ledger",type=Path)
    a=p.parse_args()
    if a.private_ledger:
        if not a.private_ledger.name.endswith(".NON_DRIVABLE.jsonl"):
            p.error("private ledger must end in .NON_DRIVABLE.jsonl")
        with a.private_ledger.open("x") as f:
            result=run(a.geometry,ledger=f)
    else:
        result=run(a.geometry)
    print(json.dumps(result,sort_keys=True,indent=2))
