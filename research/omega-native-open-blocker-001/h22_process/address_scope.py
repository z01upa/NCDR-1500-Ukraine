"""Inspect distinct physical S4/S5 namespaces and S8 presence. Read-only."""
import json,struct,sys
from collections import Counter
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile
from ncdr_mac.native_container import parts,inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read
PINS=('baf288f76fb7bdcd5da2cd74ac018c1786261e8414c75b3e00301d7a04e2e688','87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0','8abed40b08f8e2089f6e4d91cb8fe4b46ba418d9b64ac7cfa135f662e0836d7b')
APINS=('fb7cf48803bdf46e1b896495904842e889693e57408d590c742b90b4c0e2ac1d','b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c')
def require(flag,msg):
    if not flag: raise ValueError(msg)
def get(path,i):
    if i==2: b=path.read_bytes()
    else:
        require(sha256(path.read_bytes()).hexdigest()==APINS[i],'archive/profile mismatch')
        with ZipFile(path) as z:
            m=json.loads(z.read('H6-MANIFEST.json'))
            require(m['native_accepted'] is False and m['drivable'] is False and not {'S8','IOF','IL'}.intersection(m['resources']),'wrong manifest')
            [name]=[x for x in z.namelist() if x.endswith('.mp0lab')]
            b=z.read(name)
    require(sha256(b).hexdigest()==PINS[i],'graph revision mismatch')
    return b
def scan(b,graph):
    _,rows,_,blocks=parts(b); h={}; c=Counter(parcels=0,S5=0,S8=0,opaque_zero=0,tag_nonzero=0)
    if graph: c.update(S4_heads=0,same_number_S4_S5=0)
    example=[]
    for p,(r,z) in enumerate(zip(rows,blocks,strict=True)):
        d=z if r[5]==r[6] else inflate(z,r[5]); a,n,e=struct.unpack_from('<HHH',d,20); s,k,t=struct.unpack_from('<HHH',d,32)
        require(46<=a<=e<=s<=t<=len(d) and e-a==14*n and t-s==11*k and n<=4096,'bad S5/S8 extent')
        c.update(parcels=1,S5=n,S8=k)
        for q,tag,rd,w in struct.iter_unpack('<HBII',d[s:t]):
            require(q<n,'invalid S8 edge'); c.update(opaque_zero=(w==0),tag_nonzero=bool(tag))
        if graph:
            g=read(d); require(len(g['edges'])==n and all(j<4096 for j in g['nodes']),'packed domain')
            h.update((p*4096+j,tuple(g['coordinates'][j])) for j in g['nodes'])
            c.update(S4_heads=len(g['nodes']),same_number_S4_S5=sum(j<n for j in g['nodes']))
            if p==40:
                require(18<n and 18 in g['nodes'],'invalid control')
                example=[g['coordinates'][j] if not f else None for f,j in g['edges'][18]['ends']]
    return dict(c),h,example
def read_head(ref,digest,h):
    rev,role,key=ref
    require(rev==digest,'reference belongs to another MP0')
    require(role=='S4','IL expects S4, not S5')
    require(type(key) is int and key in h,'not an S4 head')
    return h[key]
def denied(f,*args):
    try: f(*args)
    except ValueError as e: return str(e)
    raise ValueError('negative control accepted')
def run(paths):
    (a,x,ea),(b,y,eb),(c,_,_)=[scan(get(p,i),i!=2) for i,p in enumerate(paths)]
    require(a['S8']==b['S8']==0 and c['opaque_zero']==c['S8']>0,'unexpected S8 control')
    k=0x28012; shared=x.keys()&y.keys(); eq=sum(x[j]==y[j] for j in shared)
    require(k in shared and len(ea)==len(eb)==2 and None not in ea+eb and x[k] not in ea and y[k] not in eb,'wrong namespace witness')
    read_head((PINS[0],'S4',k),PINS[0],x)
    return dict(profiles=dict(kharkiv=a,dual=b,historical_detached=c),mp0_sha256=PINS,
                stale_S4=dict(old=len(x),dual_valid=len(shared),same_XY_not_identity=eq,wrong_XY=len(shared)-eq),
                control={'packed':hex(k),'valid_both_namespaces':True,'S4_not_S5_endpoint':True},
                rejected=[denied(read_head,(PINS[0],'S5',k),PINS[0],x),denied(read_head,(PINS[0],'S4',k),PINS[1],y),denied(get,paths[1],0)],
                iof_and_il_emitted=False,native_accepted=False,release='NO_GO')
if __name__=='__main__':
    require(len(sys.argv)==4,'require city ZIP, dual ZIP and detached MP0')
    print(json.dumps(run(tuple(map(Path,sys.argv[1:]))),indent=2,sort_keys=True))
