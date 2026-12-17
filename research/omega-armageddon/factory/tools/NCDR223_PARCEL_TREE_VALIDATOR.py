#!/usr/bin/env python3
"""Independent no-false-negative proof across all descendants and identity/extent audit."""
import struct

def check_rect(r):
    if len(r)!=4 or any(type(x) is not int for x in r) or not (
         -18000000<=r[0]<=r[2]<=18000000 and -9000000<=r[1]<=r[3]<=9000000):
        raise ValueError("invalid fixed-point rectangle")
def envelope(rects):
    return tuple(fn(r[i] for r in rects) for i,fn in enumerate((min,min,max,max)))
def fits(w,r):
    return w[0]<=r[0]<=r[2]<=w[2] and w[1]<=r[1]<=r[3]<=w[3]
def geometric(rows,w):
    # Work backwards. Compute actual subtree envelopes independent of builder
    # rank, then test the OEM's one-sided pruning at every split.
    if not rows:raise ValueError("empty rectangle directory")
    sub=[None]*len(rows); issues=[]
    for i in range(len(rows)-1,-1,-1):
        r=rows[i]; check_rect(r)
        k=((i+1).bit_length()-1)%4
        live=[r]
        for side,j in enumerate((2*i+1,2*i+2)):
            if j>=len(rows):continue
            envelope_j=sub[j]
            live.append(envelope_j)
            if (side==1 and k<2 and envelope_j[k]<r[k]) or (side==0 and k>=2 and envelope_j[k]>r[k]):
                issues.append(dict(parent=i,child=j,slot=k,split=r[k],child_envelope=envelope_j))
        sub[i]=envelope(live)
    if not fits(w,sub[0]):raise ValueError("root excludes catalog coverage")
    return issues
def traverse(rows,p,w):
    out=[]; visited=[]
    def step(i,axis,region):
        if i>=len(rows) or not (region[0]<=p[0]<=region[2] and region[1]<=p[1]<=region[3]):return
        r=rows[i];visited.append(i)
        if r[0]<=p[0]<=r[2] and r[1]<=p[1]<=r[3]:out.append(i)
        a=list(region); b=list(region)
        if axis<2:b[axis]=r[axis]
        else:a[axis]=r[axis]
        branches=((2*i+1,a),(2*i+2,b))
        if p[axis%2]>r[axis]:branches=branches[::-1]
        for j,next_region in branches:step(j,(axis+1)%4,next_region)
    step(0,0,w)
    return out,visited
def audit(old,new,w,expected_new=None):
    old_map={a.key:(a.rectangle,a.extent) for a in old}; new_map={a.key:(a.rectangle,a.extent) for a in new}
    if len(new_map)!=len(new) or len(old_map)!=len(old):raise ValueError("duplicate record identity")
    if any(new_map.get(key)!=record for key,record in old_map.items()):raise ValueError("old rectangle or extent changed")
    if set(new_map)-set(old_map)!=({expected_new} if expected_new else set()):raise ValueError("unexpected new identities")
    if expected_new and new_map[expected_new][1] is not None:raise ValueError("unverified new extent masquerades as payload")
    errs=geometric([a.rectangle for a in new],w)
    if errs:raise ValueError(f"invalid subtree split {errs[0]}")
    return {a.key:i for i,a in enumerate(new)}
def quantized_bbox(samples):
    if not samples:raise ValueError("no fixed-point samples")
    for x,y in samples:check_rect((x,y,x,y))
    return envelope([(x,y,x,y) for x,y in samples])
def binary(rows):
    return b"".join(struct.pack("<4i",*r) for r in rows)
