"""Cross-check IL physical head against exact RD owner and target rectangles."""
from collections import Counter,defaultdict
from pathlib import Path
import hashlib,json,struct as s,sys
from il_heads import logical,heads,parts,inflate
from join import lists
from tools.NCDR224_INDEPENDENT_VERIFIER import s0

def bound(a):
    x,y,dx,dy=a
    return (min(x,x+dx),min(y,y+dy),max(x,x+dx),max(y,y+dy))
def measure(xy,a,b,c,d):
    def inside(b):
        x,y=xy
        return b[0]<=x<=b[2] and b[1]<=y<=b[3]
    x,y,z,w=map(inside,(a,b,c,d))
    return dict(total=1,owner=x,target=y,both=x and y,neither=not x and not y,
                shifted_owner=z,shifted_target=w,shifted_both=z and w)

def validate_owner_profile(counts):
    if counts["total"]!=counts["owner"]:raise ValueError("IL head lies outside its IOF owner RD rectangle")

def run(dp):
    mp,rd,iof,il=[next(dp.glob('*.'+r)) for r in ('MP0','RD','IOF','IL')]
    raw=rd.read_bytes(); n=s.unpack_from('<I',raw,86)[0]
    if len(raw)!=94+60*n:raise ValueError('RD extent')
    ids=[s.unpack_from("<I",raw,94+60*i)[0] for i in range(n)]
    bounds=[bound(s.unpack_from('<4i',raw,102+60*i)) for i in range(n)]
    io=logical(iof)
    c=Counter()
    for k,(p,_) in enumerate(s.iter_unpack('<IH',io[94:])):
        b=bounds[k];c[('explicit' if p else 'implicit')+'_rd_point_extent']+=b[:2]==b[2:]
    wanted=defaultdict(list)
    for a,b,k in lists(io,logical(il),n):
        p,i=divmod(k,4096);wanted[p].append((a,b,i))
    _,r,_,z=parts(mp.read_bytes())
    for p,req in wanted.items():
        buf=inflate(z[p],r[p][5]);h=heads(buf)
        a,nxy,b=s.unpack_from('<HHH',buf,0)
        xy,_=s0(buf[a:b],nxy)
        for o,t,i in req:
            if i>=len(h) or not h[i]:raise ValueError('head')
            c.update(same_rd0=ids[o]==ids[t], shifted_same_rd0=ids[(o+1)%n]==ids[(t+1)%n])
            c.update(measure(xy[i],bounds[o],bounds[t],bounds[(o+1)%n],bounds[(t+1)%n]))
    return dict(region=mp.stem,sha256={p.suffix:hashlib.sha256(p.read_bytes()).hexdigest() for p in (mp,rd,iof,il)},counts=dict(c),scope='READ_ONLY_EXPLICIT_HEAD_RD_OWNER_RECTANGLE')
if __name__=='__main__':
    result=[run(Path(p)) for p in sys.argv[1:]]
    for r in result:validate_owner_profile(r['counts'])
    print(json.dumps(result,indent=2))
