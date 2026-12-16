"""Correct detached RD geometry to enclose all physically bound S5 endpoints."""
import argparse, hashlib, json, struct
from pathlib import Path
from ncdr_mac.native_container import parts,inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read

MP0='947b2d1b1980a148ae22bebbc409b17eec6ec18dc5329720d171a8e58da2c3c2'
RD='1f43abce3f4f1cce30a7e2a01b4e1d4c1faa7a0e65599ccdb311e2aec257eca9'
INDEX='4f97314f3a98054b390383d7376f221aa1536fb13f62bd27073fe06a50bdb344'
LEDGER='f5742cd359ecb42d4788f3234268bada03b63770dc38e9889b1877dd63099f3a'
SRC='b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52'

def digest(raw): return hashlib.sha256(raw).hexdigest()
def need(ok,what):
    if not ok:raise ValueError(what)
def known(path,sha):
    raw=path.read_bytes()
    need(digest(raw)==sha,'hash mismatch for '+path.name)
    return raw
def box(points):
    need(len(points)>=2,'insufficient distinct endpoints')
    x=min(x for x,y in points);y=min(y for x,y in points)
    return x,y,max(a for a,b in points)-x,max(b for a,b in points)-y
def audited(old,new,points):
    need(old[:8]==new[:8] and old[24:]==new[24:],'non-geometric RD fields differ')
    x,y,dx,dy=[int.from_bytes(new[i:i+4],'little',signed=True) for i in (8,12,16,20)]
    need(dx>=0 and dy>=0 and all(x<=a<=x+dx and y<=b<=y+dy for a,b in points),'RD bounds exclude endpoints')
    need(any(a==x for a,b in points) and any(b==y for a,b in points) and
         any(a==x+dx for a,b in points) and any(b==y+dy for a,b in points),'bounds not tight')
def run(mp,rd,index,ledger,out):
    need(out.name.endswith('.NON_DRIVABLE.rdlab'),'require detached output')
    old=known(rd,RD);raw=known(mp,MP0);idx=json.loads(known(index,INDEX))['index']
    state=json.loads(ledger.read_bytes()); rows=state['physical_binding']['private_occurrence_rows']
    need(state['candidate_sha256']==MP0 and digest(json.dumps([MP0,SRC,rows],separators=(',',':')).encode())==LEDGER,'ledger identity')
    lookup={(r[0],r[1]):r for r in rows}
    _,r,_,z=parts(raw); gs=[read(inflate(st,line[5])) for line,st in zip(r,z,strict=True)]
    need(len(old)==94+60*len(idx),'RD count')
    result=bytearray(old[:94]); missing=changed=0; physical=set(); sources=0
    for k,key in enumerate(sorted(idx)):
        offset=94+60*k;orig=old[offset:offset+60]
        need(orig[24:].rstrip(bytes(1))==key.encode('ascii'),'RD ordinal/label mismatch')
        (label,segments),=idx[key][2].items()
        pts=set()
        for w,j,version in segments:
            _,_,name,u,v,a,b,mm,word,reps=lookup[w,j]
            need(name==label and version>0 and u!=v,'source identity')
            endpoints=[tuple(gs[p]['coordinates'][n]) for p,n in (a,b)]
            for p,i,forward,_ in reps:
                need((p,i) not in physical,'duplicate S5')
                physical.add((p,i)); g=gs[p]
                decoded=[tuple(g['secondary' if foreign else 'coordinates'][n]) for foreign,n in g['edges'][i]['ends']]
                need(decoded==(endpoints if forward else endpoints[::-1]),'S5 endpoints')
            pts.update(endpoints);sources+=1
        x,y=struct.unpack_from('<2i',orig,8)
        missing+=not all(a==x and b==y for a,b in pts)
        new=orig[:8]+struct.pack('<4i',*box(pts))+orig[24:]
        audited(orig,new,pts)
        changed+=orig!=new;result.extend(new)
    with out.open('xb') as f:f.write(result)
    return dict(mp0=MP0,old_rd=RD,rd=digest(result),roads=len(idx),changed=changed,
                old_point_bounds_excluded_geometry=missing,source_segments=sources,physical_s5=len(physical),
                native_search=False,unknown_rd_fields_unchanged=True,s8_written=False,release='NO_GO')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('mp','rd','index','ledger','out'):p.add_argument(name,type=Path)
    print(json.dumps(run(**vars(p.parse_args())),indent=2,sort_keys=True))
