"""Read-only stock RD coordinate hypotheses against actual S8-labelled S5 geometry."""
from collections import defaultdict, Counter
from pathlib import Path
from struct import unpack_from,iter_unpack
import hashlib, sys,json
from ncdr_mac.native_container import parts,inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import s0

def compare(xy,rd):
    x,y,dx,dy=rd
    observed=(min(x for x,y in xy),min(y for x,y in xy),max(x for x,y in xy),max(y for x,y in xy))
    box=(min(x,x+dx),min(y,y+dy),max(x,x+dx),max(y,y+dy))
    return dict(anchor_is_endpoint=(x,y) in xy,delta_endpoint=(x+dx,y+dy) in xy,
                anchor_is_min=observed[:2]==(x,y), box_exact=box==observed,
                box_contains=all(box[i]<=observed[i] and observed[i+2]<=box[i+2] for i in (0,1)),
                negative_delta=(dx<0 or dy<0),anchor_zero=(x,y)==(0,0),delta_zero=(dx,dy)==(0,0))
def run(folder,n):
    mp,rd=(next(folder.glob('*.'+s)).read_bytes() for s in ('MP0','RD'))
    nrd,=unpack_from('<I',rd,86)
    if len(rd)!=94+60*nrd:raise ValueError('RD extent')
    _,reports,_,streams=parts(mp)
    roads=defaultdict(set); c=Counter()
    for p,z in zip(reports[:n],streams[:n],strict=True):
        b=inflate(z,p[5])
        d=[unpack_from('<HH',b,4*i) for i in range(11)]
        # In stock S0 and S2 coordinate indexes are slot-based, including continuation slots.
        a,_=s0(b[d[0][0]:d[1][0]],d[0][1]);t,_=s0(b[d[2][0]:d[3][0]],d[2][1],True)
        if d[6][0]-d[5][0]!=14*d[5][1] or d[9][0]-d[8][0]!=11*d[8][1]:
            raise ValueError('S5/S8 stride')
        for edge,tag,key,_ in iter_unpack('<HBII',b[d[8][0]:d[9][0]]):
            if tag or key>=nrd or edge>=d[5][1]:raise ValueError('S8 reference')
            q=d[5][0]+edge*14
            f,=unpack_from('<H',b,q)
            u,v=unpack_from('<HH',b,q+6)
            roads[key].add((t if f&4096 else a)[u])
            roads[key].add((t if f&8192 else a)[v])
            c['s8_rows']+=1
    for k,xy in roads.items():c.update(compare(xy,unpack_from('<4i',rd,94+60*k+8)))
    return {'mp0_sha256':hashlib.sha256(mp).hexdigest(),'rd_sha256':hashlib.sha256(rd).hexdigest(),
            'blocks_sampled':min(n,len(reports)),'distinct_road_ordinals':len(roads),'counts':dict(c),
            'scope':'partial stock parcel sample; S8-labelled S5 endpoints, not device search; a missing match may lie outside sample'}
if __name__=='__main__':
    print(json.dumps([run(Path(p),int(sys.argv[1])) for p in sys.argv[2:]],indent=2,sort_keys=True))
