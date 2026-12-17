#!/usr/bin/env python3
"""Build an OEM-searchable complete-array parcel index. Does not write MP0."""
from dataclasses import dataclass

AXES=(0,1,2,3)   # xmin, ymin, xmax, ymax
@dataclass(frozen=True)
class Parcel:
    key:str                 # source identity, not a physical ordinal
    rectangle:tuple
    extent:tuple | None     # original (file offset, raw size, packed size); absent for structural fixtures

def left_size(n):
    if n<=1:return 0
    last_level=n.bit_length()-1
    prior_half=(1<<(last_level-1))-1
    return prior_half+min(n-((1<<last_level)-1),1<<(last_level-1))

def build(entries):
    entries=list(entries)
    if not 1<=len(entries)<=65535 or len(set(e.key for e in entries))!=len(entries):
        raise ValueError("invalid count or duplicate source identity")
    result=[None]*len(entries)
    def place(xs,i,depth):
        if not xs:return
        a=AXES[depth%4]
        xs.sort(key=lambda e:(e.rectangle[a],e.rectangle,e.key))
        k=left_size(len(xs))
        result[i]=xs[k]
        place(xs[:k],2*i+1,depth+1)
        place(xs[k+1:],2*i+2,depth+1)
    place(entries,0,0)
    if any(x is None for x in result):raise AssertionError("sparse tree")
    return result

def insert_keep_interior(original,new):
    """Shortest valid augmenting path among leaves. Keep every interior row fixed."""
    from collections import deque
    from tools.NCDR223_PARCEL_TREE_VALIDATOR import envelope,fits,audit
    n=len(original)
    if not 1<=n<65535:raise ValueError("invalid original directory size")
    boundary=(n+1)//2
    rows=[e.rectangle for e in original]
    w=envelope([*rows,new.rectangle])
    windows=[w]*(n+1)
    for i in range(boundary):
        k=((i+1).bit_length()-1)%4
        left=list(windows[i]); right=list(windows[i])
        if k<2:right[k]=rows[i][k]
        else:left[k]=rows[i][k]
        windows[2*i+1]=tuple(left)
        if 2*i+2<=n:windows[2*i+2]=tuple(right)
    starts=[i for i in range(boundary,n+1) if fits(windows[i],new.rectangle)]
    todo=deque(starts); prev={i:None for i in starts}
    while todo:
        i=todo.popleft()
        if i==n:
            path=[i]
            while prev[i] is not None:
                i=prev[i];path.append(i)
            path.reverse()
            result=[*original,new]
            for src,dest in zip(path,path[1:]):
                result[dest]=original[src]
            result[path[0]]=new
            audit(original,result,w,new.key)
            return result,path,starts
        for j in range(boundary,n+1):
            if j not in prev and fits(windows[j],rows[i]):
                prev[j]=i;todo.append(j)
    raise ValueError("no placement with all original internal rows fixed")
