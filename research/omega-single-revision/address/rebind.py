"""Rebind existing detached address shards to independently read 947b candidate."""
from pathlib import Path
import sys,json
from pair import context,bind,sha,need,audit,roads,parts,inflate,read,BASE,SRC
from lookup import load

CANDIDATE='947b2d1b1980a148ae22bebbc409b17eec6ec18dc5329720d171a8e58da2c3c2'

def main(base,mp,ledger,index,receipt,reader,out):
    extent,old,_=context(base)
    pinned=mp.read_bytes()
    need(sha(pinned)==CANDIDATE,'candidate hash drift')
    envelope=json.loads(ledger.read_bytes())
    need(envelope['candidate_sha256']==CANDIDATE,'ledger not bound to MP0')
    data=envelope['physical_binding']; rows=data['private_occurrence_rows']
    need(sha(json.dumps([CANDIDATE,SRC,rows],separators=(',',':')).encode())==data['binding_sha256'],'ledger checksum')
    lookup={(r[0],r[1]):r for r in rows}
    need(len(lookup)==109611==len(rows) and old.keys()<=lookup.keys(),'ledger extent')
    _,blocks,_,z=parts(pinned)
    gs=[read(inflate(s,x[5])) for s,x in zip(z,blocks,strict=True)]
    db=load(index,receipt,reader)
    out.mkdir()
    counts=[]; selected=set(); moved=0
    for h in range(11):
        members=sorted((key,v) for key,v in db.rows.items() if v['shard']==h)
        labels=[k for k,v in members]
        prov={k:v['source'] for k,v in members}
        keys={(w,i) for ref in prov.values() for entries in ref.values() for w,i,_ in entries}
        for key in keys:
            a,b=old[key],lookup[key]
            need(a[:5]==b[:5] and a[7:]==b[7:],'source or slot provenance drift')
            moved+=int(a[5:7]!=b[5:7])
        need(selected.isdisjoint(keys),'duplicate segment across shards')
        selected.update(keys)
        spec,n,m=bind((extent,lookup,gs),labels,prov)
        rr=roads.encode(spec)
        a,b=(out/f'{h}.{k}.lab' for k in ('RD','CTY'))
        a.write_bytes(rr['EU.RD']);b.write_bytes(rr['EUZ.CTY'])
        audit(a.read_bytes(),b.read_bytes(),spec)
        counts.append(dict(keys=len(labels),segments=n,physical=m,RD=sha(a.read_bytes()),CTY=sha(b.read_bytes())))
    print(json.dumps(dict(candidate_sha256=CANDIDATE,release='NO_GO',scope='DETACHED_PHYSICAL_BINDING_ONLY',
        s8_entries=sum(g['index'][8][1] for g in gs),s8_bytes=sum(len(g['sections'][8]) for g in gs),
        s8_nonempty_blocks=sum(bool(g['sections'][8]) for g in gs),shards=counts,
        total_keys=len(db.keys),verified_segments=len(selected),selected_with_updated_endpoint_keys=moved,
        new_geometry_outside_existing_shards=len(lookup.keys()-old.keys()),native_search=False),indent=2))
if __name__=='__main__':main(*map(Path,sys.argv[1:]))
