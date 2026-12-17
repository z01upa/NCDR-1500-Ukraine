"""Narrow diagnostic for BNLZ degree-8 control; never alters generic reader."""
import struct
from collections import Counter
def verify(raw):
    idx=[struct.unpack_from('<HH',raw,i*4) for i in range(11)]
    off,c=zip(*idx)
    if off[0]!=46 or list(off)!=sorted(off) or off[-1]+struct.unpack_from('<H',raw,44)[0]!=len(raw):
        raise ValueError('directory')
    s4=raw[off[4]:off[5]];s5=raw[off[5]:off[6]]
    if len(s4)!=10*c[4] or len(s5)!=14*c[5] or c[0]!=c[4]:raise ValueError('length')
    nodes={};j=0
    while j<len(s4):
        d=s4[j]&15
        if not 1<=d<=8:raise ValueError('degree')
        width,header=(20,4) if d>=5 else (10,2)
        if j+width>len(s4):raise ValueError('width')
        nodes[j//10]=list(struct.unpack_from('<'+'H'*d,s4,j+header));j+=width
    actual={i:Counter() for i in nodes}
    for eid in range(c[5]):
        flags=struct.unpack_from('<H',s5,14*eid)[0]
        for side in range(2):
            n=struct.unpack_from('<H',s5,14*eid+6+side*2)[0]
            if flags&(1<<(12+side)):
                if n>=c[2]:raise ValueError('foreign')
            else:
                if n not in actual:raise ValueError('not a head')
                actual[n][eid]+=1
    if actual!={i:Counter(refs) for i,refs in nodes.items()}:raise ValueError('incidence')
    return dict(degree8_slots=[i for i,r in nodes.items() if len(r)==8],declared_slots=c[4],decoded_heads=len(nodes),checked_edges=c[5])
