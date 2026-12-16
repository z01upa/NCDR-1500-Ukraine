"""Verify that the ledger's cross-parcel roads resolve from decoded bytes."""
import hashlib,json,sys
from collections import defaultdict,Counter
from pathlib import Path
from ncdr_mac.native_container import parts,inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read as decode

MP0='947b2d1b1980a148ae22bebbc409b17eec6ec18dc5329720d171a8e58da2c3c2'
LEDGER='7fec075f3cec1d035cf6341d3a801c9373d79d7538565d1b0e521398da926706'
def require(ok,label):
    if not ok:raise ValueError(label)

def verify_refs(g,xy,owner,node,keys,p,edge):
    found=[]
    for foreign,k in edge['ends']:
        if foreign:
            # S2 uses coordinates; exclude same-owner matches only.
            options={q for q in xy[g['secondary'][k]] if q[0]!=p}
            require(len(options)==1,'ambiguous/unresolved foreign coordinate')
            q,=options
        else:q=p,k
        found.append(q)
    require(tuple(found)==keys,'oriented physical endpoint mismatch')
    return tuple(owner[q] for q in found)==node

def verify(data,rows):
    _,table,_,streams=parts(data)
    blocks=[decode(inflate(z,r[-2])) for z,r in zip(streams,table,strict=True)]
    xy=defaultdict(set)
    for p,g in enumerate(blocks):
        for i in g['nodes']:xy[g['coordinates'][i]].add((p,i))
    owner={}; inverse={}; seen=set(); source=set(); pairs=0
    for w,i,_,u,v,a,b,mm,word,copies in rows:
        k=(w,i);require(k not in source and u!=v,'duplicate/loop source occurrence')
        source.add(k)
        a,b=tuple(a),tuple(b)
        for n,q in ((u,a),(v,b)):
            require(q[1] in blocks[q[0]]['nodes'],'ledger endpoint not a node head')
            require(owner.setdefault(q,n)==n and inverse.setdefault(n,q)==q,'source/node head not bijective')
        want={a[0],b[0]}
        require(len(copies)==len(want) and {c[0] for c in copies}==want,'physical copy owner mismatch')
        pairs+=len(want)==2
        for p,j,forward,local_ids in copies:
            require((p,j) not in seen and type(forward)==bool,'duplicate/invalid physical occurrence')
            seen.add((p,j));g=blocks[p];e=g['edges'][j]
            nodes,keys=((u,v),(a,b)) if forward else ((v,u),(b,a))
            require(local_ids==[n for n,q in zip(nodes,keys) if q[0]==p],'local IDs')
            require(e['length_word']==word and word>0 and mm>0,'physical length mismatch')
            require(verify_refs(g,xy,owner,nodes,keys,p,e),'source endpoint mismatch')
    require(len(seen)==sum(len(g['edges']) for g in blocks),'unbound S5')
    require(len(owner)==sum(len(g['nodes']) for g in blocks),'unbound heads')
    return dict(logical=len(source),physical=len(seen),heads=len(owner),parcels=len(blocks),
                cross_parcel_pairs=pairs,release='NO_GO',mp0=MP0,ledger=LEDGER)

def main(lab):
    data=(lab/'candidate.NON_DRIVABLE.mp0lab').read_bytes()
    lb=(lab/'migrated-ledger.private.json').read_bytes()
    require(hashlib.sha256(data).hexdigest()==MP0 and hashlib.sha256(lb).hexdigest()==LEDGER,'wrong revision')
    ledger=json.loads(lb)
    require(ledger['candidate_sha256']==MP0,'unbound ledger')
    print(json.dumps(verify(data,ledger['physical_binding']['private_occurrence_rows']),indent=2))
if __name__=='__main__':main(Path(sys.argv[1]))
