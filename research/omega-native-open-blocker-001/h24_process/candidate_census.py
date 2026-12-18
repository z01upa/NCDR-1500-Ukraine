"""Read-only census for the single pinned original DELFT street, not provider order."""
import argparse
from collections import Counter
import hashlib,json,struct,sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'h23_process'))
from native_address import MP0_SHA,RD_SHA,CTY_SHA,pin,parcel,table,split,expected_range,FORMATS

RD=357959
QUERIES=(124,125,126)
def admits(sel,bounds,q):
    return sel!=3 and (sel==2 or sel==q%2) and min(bounds)<=q<=max(bounds)

def run(mp,rd):
    m=pin(mp,MP0_SHA); r=pin(rd,RD_SHA)
    entry=r[94+60*RD:154+60*RD]
    assert struct.unpack_from('<I',entry)[0]==19007 and entry[24:].split(b'\0')[0]==b'OUDE DELFT'
    pn=struct.unpack_from('<I',m,86)[0]; owner_parcels={}
    candidates={q:[] for q in QUERIES}; section_counts={s:0 for s in (7,8,9)}
    for n in range(pn):
        p=parcel(m,n)
        used=Counter()
        s5_at,s5_count,s5_end=struct.unpack_from('<HHH',p,20)
        assert s5_end-s5_at==14*s5_count
        for sec in (7,8,9):
            wire,k=table(p,sec); w=FORMATS[sec][0]
            for i,row in enumerate(struct.iter_unpack(f'<{w}s',wire)):
                b,=row
                if struct.unpack_from('<I',b,3)[0]!=RD: continue
                edge,tag,_=split(b)
                assert edge<s5_count
                used[sec]+=1; section_counts[sec]+=1
                selectors,ends,*_=expected_range(b,sec)
                flags=struct.unpack_from('<H',p,s5_at+edge*14)[0]
                for q in QUERIES:
                    for side,(sel,bounds) in enumerate(zip(selectors,ends,strict=True)):
                        if admits(sel,bounds,q):
                            candidates[q].append(dict(parcel=n,section=sec,row=i,S5=edge,S5_key=f'0x{n*4096+edge:08x}',
                                side_slot=side,selector=sel,stored_from_foreign=bool(flags&0x1000),
                                stored_to_foreign=bool(flags&0x2000),
                                wire_sha256=hashlib.sha256(b).hexdigest()))
        if used: owner_parcels[str(n)]=dict(used)
    assert {x['S5'] for x in candidates[125] if x['parcel']==5527}=={335,345}
    return dict(scope='host census; ordinal iteration is not stock traversal and raw row matches are not final selections',
                mp0_sha256=MP0_SHA,rd_sha256=RD_SHA,RD=RD,catalogue_parcels=pn,
                owner_sections=section_counts,owner_parcels=owner_parcels,
                query_eligible_rows=candidates,release='NO_GO')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('mp0',type=Path)
    p.add_argument('rd',type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.mp0,a.rd),indent=2,sort_keys=True))
