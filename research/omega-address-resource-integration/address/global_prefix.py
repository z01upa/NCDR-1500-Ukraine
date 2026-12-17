"""Single synthetic RT/RL over pinned historical host index. Never activates a road ID."""
import struct,json,sys,hashlib
from pathlib import Path
from ncdr_mac.zip1 import decode_bytes
from address_wrappers import wrap
I=struct.Struct('<III')
R=struct.Struct('<BIBII')
def need(x):
    if not x: raise ValueError('index mismatch')
def stock(rt,cl,rl):
    offsets=sorted(set(r for _,_,r in struct.iter_unpack('<I36sI',cl[94:])))
    need(offsets[0]==0)
    sizes=[];witness=0
    for r,s in zip(offsets,offsets[1:]+[len(rt)-94]):
        a,b,n=I.unpack_from(rt,94+r)
        need(r+12+14*n==s)
        sizes.append(n)
        if witness or n<=1024:continue
        for ch,q,m,j,c in R.iter_unpack(rt[106+r:94+s]):
            if m<2 or c!=2: continue
            one=R.unpack_from(rt,106+r+q*14)
            two=R.unpack_from(rt,106+r+(q+1)*14)
            if one!=(0,0,0,j,1) or two[3:]!=(j+1,1): continue
            v=101+61*(a+j)
            x,y=[rl[h:h+46].split(b'\0')[0] for h in (v,v+61)]
            if len(y)>len(x) and y.startswith(x) and y[len(x)]==two[0]:
                witness=1;break
    return dict(sections=len(sizes),over1024=sum(n>1024 for n in sizes),largest=max(sizes),nul_exact_prefix_witness=bool(witness))
def build(keys):
    need(keys==sorted(set(keys)) and len(keys)==2548)
    rows=[None]
    def walk(i,ch,start,stop,d):
        groups={}
        if stop-start>1 or not d:
            for j in range(start,stop):
                c=(keys[j]+b'\0')[d]
                groups.setdefault(c,[]).append(j)
        q=len(rows) if groups else 0
        rows[i]=R.pack(ch,q,len(groups),start,stop-start)
        rows.extend([None]*len(groups))
        for k,(char,items) in enumerate(groups.items()):
            walk(q+k,char,items[0],items[-1]+1,d+1)
    walk(0,42,0,len(keys),0)
    rt=I.pack(0,len(keys)-1,len(rows))+b''.join(rows)
    rl=b''.join(struct.pack('<I3x46s8x',i,x) for i,x in enumerate(keys))
    h=bytes(84)
    return wrap(h+struct.pack('<HII',22,0,len(rt)+94)+rt),wrap(h+struct.pack('<HII',21,len(keys),0)+rl)
def check(rt,rl,keys):
    b,e=[decode_bytes(z)[1] for z in (rt,rl)]
    a,last,n=I.unpack_from(b,94)
    need((a,last)==(0,len(keys)-1) and len(b)==106+14*n and len(e)==94+61*len(keys))
    need(struct.unpack_from('<HII',b,84)==(22,0,len(b)) and struct.unpack_from('<HII',e,84)==(21,len(keys),0))
    seen=set();term=0
    for j,x in enumerate(keys):
        need(struct.unpack_from('<I',e,94+61*j)[0]==j and e[101+61*j:147+61*j]==x.ljust(46,b'\0'))
        i=0
        for d in range(len(x)+2):
            seen.add(i)
            ch,q,m,u,c=R.unpack_from(b,106+14*i)
            need(u<=j<u+c<=len(keys))
            if m==0:
                need(c==1 and q==0)
                term+=int(ch==0)
                break
            need(q>i and q+m<=n and d<=len(x))
            matches=[k for k in range(q,q+m) if b[106+14*k]==(x+b'\0')[d]]
            need(len(matches)==1)
            i=matches[0]
        else:raise ValueError('tree depth')
    need(len(seen)==n)
    return dict(rows=n,terminals=term,queries=len(keys),rt_bytes=len(b),rl_bytes=len(e))
if __name__=='__main__':
    source=Path(sys.argv[1]).read_bytes()
    need(hashlib.sha256(source).hexdigest()=='4f97314f3a98054b390383d7376f221aa1536fb13f62bd27073fe06a50bdb344')
    keys=sorted(k.encode('ascii') for k in json.loads(source)['index'])
    evidence={}
    for path in sys.argv[2:]:
        p=Path(path)
        evidence[p.stem]=stock(*(decode_bytes(p.with_suffix('.'+k).read_bytes())[1] for k in ('RT','CL','RL')))
    need(len(evidence)==3 and all(x['over1024'] and x['nul_exact_prefix_witness'] for x in evidence.values()))
    rt,rl=build(keys)
    need((rt,rl)==build(keys))
    report=check(rt,rl,keys)
    for a,b in ((rt[:-1],rl),(rt,rl[:-1])):
        try:check(a,b,keys)
        except ValueError:pass
        else:raise ValueError('accepted truncation')
    print(json.dumps(dict(reference=evidence,readback=report,sha256=[hashlib.sha256(x).hexdigest() for x in (rt,rl)],native=False,rd_link=False,status='NO_GO'),indent=2))
