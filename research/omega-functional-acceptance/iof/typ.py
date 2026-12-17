"""Verify original RD/TYP derivation of explicit IL labels; read-only."""
from il_heads import *
def compose(stem, suffix):return (stem+b" "+suffix if suffix else stem)[:45]

def compare(rd,typ,iof,il):
    n,t=[struct.unpack_from('<I',x,86)[0] for x in (rd,typ)]
    if len(rd)!=94+60*n or len(typ)!=94+54*t or len(iof)!=94+6*n:raise ValueError('extent')
    types=[]
    for i in range(t):
        at=94+54*i
        raw=typ[at+13:at+54]
        types.append(raw.split(b"\0",1)[0])
    roads=[]
    for i in range(n):
        at=94+60*i
        v=struct.unpack_from('<I',rd,at+4)[0]
        raw=rd[at+24:at+60]
        roads.append((raw.split(b"\0",1)[0],(v>>8)&65535))
    c=Counter();at=94
    for owner,(p,q) in enumerate(struct.iter_unpack('<IH',iof[94:])):
        if not p:
            if not q&32768:raise ValueError('implicit flag')
            continue
        if at!=p or q<2 or q&32768:raise ValueError('explicit span')
        for _ in range(q):
            target=struct.unpack_from('<I',il,at)[0]
            if target>=n or target==owner:raise ValueError('target')
            end=il.index(0,at+11)
            real=il[at+11:end]
            at=end+1
            stem,k=roads[target]
            if k>=t:raise ValueError('type out of range')
            expected=stem+b' '+types[k] if types[k] else stem
            shifted=types[(k+1)%t]
            c.update(total=1, capped_exact=real==compose(stem,types[k]), clipped=len(expected)>45,exact=real==expected,zero_type=k==0,empty_type=not types[k],
                     shifted_exact=real==(stem+b' '+shifted if shifted else stem),
                     mismatch=real!=expected)
    if at!=len(il):raise ValueError('tail')
    return dict(types=t,counts=dict(c))
def run(dp):
    paths=[next(dp.glob('*.'+e)) for e in ('RD','TYP','IOF','IL')]
    return dict(region=paths[1].stem,sha256={p.suffix:hashlib.sha256(p.read_bytes()).hexdigest() for p in paths},
                **compare(paths[0].read_bytes(),*(logical(p) for p in paths[1:])))
if __name__=='__main__':print(json.dumps([run(Path(p)) for p in sys.argv[1:]],indent=2))
