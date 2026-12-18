"""One-off independent logical RD/RT/RL/CT/CL audit, no author compiler imports."""
import argparse
import json
import struct
from collections import defaultdict
from hashlib import sha256
from pathlib import Path

HEADER=struct.Struct('<HII')
N=struct.Struct('<BIBII')

def need(ok, why):
    if not ok: raise ValueError(why)

def body(data, kind):
    k,n,extent=HEADER.unpack_from(data,84)
    need(k==kind and extent==len(data),'member header')
    return n,data[94:]

def exact_padded(field):
    text,_,padding=field.partition(b'\0')
    need(text and not any(padding),'name field')
    return text

def trie_group(nodes,keys):
    def by_wire(q,prefix=False):
        i=0; at=0
        for _ in range(len(q)+2):
            _,first,count,start,span=nodes[i]
            need(span and start+span<=len(keys),'node claims outside group')
            if not count or at==len(q) and prefix:
                candidates=range(start,start+span)
                return tuple(j for j in candidates
                    if (keys[j].startswith(q) if prefix else keys[j]==q))
            byte=q[at] if at<len(q) else 0
            choices=[j for j in range(first,first+count) if nodes[j][0]==byte]
            if not choices:return ()
            need(len(choices)==1 and choices[0]>i,'duplicate byte or recursive offset')
            i=choices[0]
            at+=bool(byte)
        raise ValueError('trie loop')
    prefixes=defaultdict(list)
    for j,k in enumerate(keys):
        need(by_wire(k)==(j,),'exact match does not follow intended wire path')
        for i in range(1,len(k)+1):
            prefixes[k[:i]].append(j)
    for q,positions in prefixes.items():
        need(by_wire(q,True)==tuple(positions),'incorrect prefix match')
    for key in keys[:1]:
        need(not by_wire(key+b'!') and not by_wire(key+b'!',True),'false positive query')
    return len(prefixes)

def run(docs):
    ct,cl,rt,rl,rd=(docs[k] for k in ['CT','CL','RT','RL','RD'])
    n,ct=body(ct,20); need(n*N.size==len(ct),'CT extent')
    cities,cl=body(cl,19); cls=list(struct.iter_unpack('<I36sI',cl));need(cities==len(cls)==2,'CL extent')
    citynames=[exact_padded(r[1]) for r in cls]
    cityprefixes=trie_group(list(N.iter_unpack(ct)),citynames)
    n,rl=body(rl,21); rls=list(struct.iter_unpack('<I3x46s8x',rl));need(n==len(rls),'RL extent')
    n,rd=body(rd,4); rds=list(struct.iter_unpack('<IIiiii36s',rd));need(n==len(rds),'RD extent')
    _,rt=body(rt,22)
    seen=set()
    out={}
    groups={}
    for i,(city,name,off) in enumerate(cls):
        stop=cls[i+1][2] if i+1<len(cls) else len(rt)
        lo,hi,nodes=struct.unpack_from('<III',rt,off)
        need(0<=lo<=hi<len(rls) and stop-off==12+nodes*N.size,'RT root span')
        selected=rls[lo:hi+1]; group=[]
        for rd_idx,field in selected:
            label=exact_padded(field)
            need(rd_idx not in seen and rd_idx<len(rds) and rds[rd_idx][0]==city
                 and rds[rd_idx][1]==0 and exact_padded(rds[rd_idx][-1])==label,
                 'RL owner, duplicate, or label mismatch')
            seen.add(rd_idx);group.append(label)
        need(group==sorted(set(group)),'group sort order')
        prefix=trie_group(list(N.iter_unpack(rt[off+12:stop])),group)
        groups[city]=set(group)
        out[citynames[i].decode()]={'rd_rows':len(group),'rt_nodes':nodes,'prefixes':prefix}
    need(len(seen)==len(rds),'unreferenced RD entries')
    return dict(cityprefixes=cityprefixes,domains=out,cross_city_equal_names=len(groups[0]&groups[1]),
                canonical_city_kosmichna=b'KOSMICHNA' in groups[0],scope='independent host lookup, not stock; NO_GO')

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('dir',type=Path); a=p.parse_args()
    docs={k:next(a.dir.glob(f'*.{k.lower()}logical')).read_bytes() for k in ['CT','CL','RT','RL','RD']}
    receipt=run(docs)
    cl=bytearray(docs['CL'])
    cl[134:138],cl[178:182]=cl[178:182],cl[134:138]
    try: run(dict(docs,CL=bytes(cl)))
    except ValueError as e: receipt['swapped_cl_root_rejected']=str(e)
    else: raise RuntimeError('swapped CL root was accepted')
    print(json.dumps(receipt,indent=2,sort_keys=True))
if __name__=='__main__':
    main()
