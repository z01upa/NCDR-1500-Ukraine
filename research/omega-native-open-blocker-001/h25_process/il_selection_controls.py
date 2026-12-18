#!/usr/bin/env python3
"""Read-only original IOF/IL: representative-head and physical-target-facet controls."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import argparse,json,struct
from ncdr_mac.native_container import parts,inflate
from ncdr_mac.zip1 import read_index,iter_decoded_blocks
from tools.NCDR224_INDEPENDENT_VERIFIER import s0
U=struct.unpack_from
PINS={
 "BNLZ": ("5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a","b29a7781ce0989b3beab49c2801010f83ba0b61b210937b9d911cc57556cc828","2b1bfde85afd2140071e0802c47538e3aa1551a161cca444d8e9d79fa8efcd1b","1d15b3cab059d182ced64ec778f62dde786acc5058853fe41ca95899dde351c2"),
 "CEZ": ("a5ec5f9b24f1dc647bc199bd08d8d0ada75623a26ce367aeb406d718a4fe9736","57b261e4e3ba80b96f3ddd43feb0d2188a1587c4fd55cd33c2b0c8c4f7d02d58","f12e40f97d546030305407a32945ebc0e803e1bfaa2f0175c0d6940b59ad80d7","9c6eaebba8b0f3ffaf5c018166817d953664de7dd72f0e15f5c86efeaff1c457"),
 "SCZ": ("d80baf4f2227bd06d87f8815370b14f01562aa8e3bf491aa6db99cd0bfb4c97a","ba7813d6f75ee4cb57f97394184287196010a1d4685dc5c214dbcd6abd70a4db","e7ccc87e80aa8619ae8ace1e9cc6688b8aee53d5dbb3a10545987c926df5544d","e19449c4dd42d5d3f364a910cf5b1d5e2c212135abf59d729770c28df9308cb7"),
}
def pin(p,want):
    b=p.read_bytes()
    if sha256(b).hexdigest()!=want: raise ValueError(f"pin mismatch: {p.name}")
    return b
def logical(b):
    import io
    f=io.BytesIO(b)
    return b''.join(v for _,v in iter_decoded_blocks(f,read_index(f,max_file_bytes=256<<20),page_profile='native_equal_size_stored'))
def section(raw,i):
    a,n=U('<HH',raw,4*i); b=U('<H',raw,4*(i+1))[0]
    return raw[a:b],n
def run(db):
    pp,rr,ip,lp=[next(db.glob('*.'+s)) for s in ('MP0','RD','IOF','IL')]
    pins=PINS[pp.stem]
    mp,rd,iof,il=(pin(p,h) for p,h in zip((pp,rr,ip,lp),pins,strict=True))
    rd_n=U('<I',rd,86)[0]; ix,il=logical(iof),logical(il)
    if len(ix)!=94+6*rd_n or len(rd)!=94+60*rd_n:raise ValueError('RD/IOF cardinality')
    # Cache RD semantic identity (not an assumption that an alias must be merged).
    resolve={}
    def identity(k):
        value=resolve.get(k)
        if value is None:
            a=94+60*k; city,word=U('<II',rd,a)
            value=(city,(word>>8)&0xffff,rd[a+24:a+60].split(b'\0',1)[0])
            resolve[k]=value
        return value
    by_owner={}; il_ptr=94
    for owner,(ptr,k) in enumerate(struct.iter_unpack('<IH',ix[94:])):
        if not ptr:
            if not k&0x8000: raise ValueError('null explicit pointer')
            continue
        if ptr!=il_ptr or not 2<=k<0x8000: raise ValueError('bad IL list extent')
        targets={}
        for j in range(k):
            target,key=U('<II',il,il_ptr)
            if not 0<=target<rd_n or target==owner or target in targets:raise ValueError('bad target')
            il_ptr=il.index(0,il_ptr+11)+1
            targets[target]=key
        by_owner[owner]=targets
    if il_ptr!=len(il):raise ValueError('IL trailing bytes')
    del ix,il,iof
    _,rows,_,blobs=parts(mp)
    del mp
    # Only retain repeat sites for an already enumerated directed owner/target.
    # If a different head appears, retain its coordinates to distinguish XY aliases.
    repeat={}; general=Counter(); collision=Counter(); cases={}; omitted=Counter()
    for pn,(row,w) in enumerate(zip(rows,blobs,strict=True)):
        raw=w if row[5]==row[6] else inflate(w,row[5])
        ed,n_e=section(raw,5)
        s4,n_h=section(raw,4)
        if len(ed)!=n_e*14 or len(s4)!=n_h*10:raise ValueError('S4/S5 span')
        at=0; heads={}
        while at<n_h:
            d=s4[10*at]&15
            if not 1<=d<=8:raise ValueError('S4 degree')
            heads[at]=d; at+=1+(d>=5)
        if at!=n_h:raise ValueError('S4 bad continuation')
        owners=defaultdict(lambda:defaultdict(dict)); cache={}
        for s,width in ((7,7),(8,11),(9,13)):
            b,n=section(raw,s)
            if len(b)!=n*width:raise ValueError('address span')
            for i in range(0,len(b),width):
                e,tag,k=U('<HBI',b,i)
                if tag or e>=n_e or k>=rd_n:raise ValueError('address range')
                ends=cache.get(e)
                if ends is None:
                    flags,_,a,c,_=U('<HIHHI',ed,14*e)
                    ends=tuple(q for bit,q in ((0x1000,a),(0x2000,c)) if not flags&bit)
                    if not set(ends)<=heads.keys():raise ValueError('non-head local S5 endpoint')
                    cache[e]=ends
                for h in ends:
                    d=owners[h][k]; d[e]=d.get(e,0)|(1<<(s-7))
        xy=None
        for h,lanes in owners.items():
            key=(pn<<12)|h
            owners_here=lanes.keys()&by_owner.keys()
            if not owners_here or len(lanes)<2:continue
            target_groups=defaultdict(list)
            for t,arms in lanes.items():
                target_groups[tuple(sorted(arms.items()))].append(t)
            groups=[(sig,v) for sig,v in target_groups.items() if len(v)>1]
            for o in owners_here:
                oa=lanes[o]; selected=by_owner[o]
                for t in lanes.keys()&selected.keys():
                    if len(oa.keys()|lanes[t].keys())<=1:continue
                    chosen=selected[t]
                    if chosen==key:
                        general['listed_head_exists_in_full_address_scan']+=1
                        if xy is None: xy,_=s0(*section(raw,0))
                        info=repeat.get((o,t))
                        if info is None:
                            repeat[o,t]=[key,xy[h],key,key,0,set()]
                        else:
                            info[1]=xy[h]
                    else:
                        if xy is None: xy,_=s0(*section(raw,0))
                        info=repeat.setdefault((o,t),[chosen,None,key,key,0,set()])
                        info[2]=min(info[2],key);info[3]=max(info[3],key)
                        info[4]+=1;info[5].add(xy[h])
                for sig,group in groups:
                    if len(oa.keys()|dict(sig).keys())<=1: continue
                    included=[t for t in group if selected.get(t)==key]
                    if not included:continue
                    for t in included:
                        tcity,ttyp,tstem=identity(t)
                        for u in group:
                            if u==o or u in selected:continue
                            ucity,utyp,ustem=identity(u)
                            same=(tcity==ucity,ttyp==utyp,tstem==ustem)
                            label=''.join(str(int(bit)) for bit in same)
                            collision[label]+=1
                            if u in by_owner:omitted[label]+=1
                            # Same owner, head, S5 target edge IDs AND S7/8/9 section masks.
                            trial=(pn,h,o,t,u)
                            proof=dict(indices=trial,degree=heads[h],owner_arms=sorted(oa.items()),target_arms=sig,
                                       excluded_has_explicit_IOF=u in by_owner)
                            if label not in cases or trial<tuple(cases[label]['indices']):cases[label]=proof
    multi=Counter(); examples=[]; missing=[]
    for (o,t),(selected,coord,lo,hi,n,alternates) in repeat.items():
        if not n: continue
        if coord is None:
            multi['selected_no_bilateral_local_associations']+=1
            if len(missing)<5:missing.append((o,t,selected,lo,hi,n))
            continue
        multi['directed_pairs_with_bilateral_repeat_sites']+=1
        if selected>lo:multi['selected_not_lowest_packed_head']+=1
        if selected<hi:multi['selected_not_highest_packed_head']+=1
        if lo<selected<hi:multi['selected_neither_extreme']+=1
        if alternates-{coord}:multi['at_least_one_alternative_different_xy']+=1
        r=repeat.get((t,o))
        if r is not None and r[1] is not None and r[4]:
            if r[0]!=selected:
                multi['reverse_selects_other_head']+=1
                if r[1]!=coord:
                    multi['reverse_selects_other_xy']+=1
                    if o<t and len(examples)<5:
                        examples.append(dict(owner=o,target=t,forward=selected,reverse=r[0],
                          forward_alternates=n,reverse_alternates=r[4],
                          forward_head_in_reverse_candidates=coord in r[5],
                          reverse_head_in_forward_candidates=r[1] in alternates))
            else:multi['reverse_selects_same_head']+=1
    return {"region":pp.stem,"pins":dict(zip(('MP0','RD','IOF','IL'),pins,strict=True)),
       "repeat_head":dict(multi),"directed_reverse_different_head_sample":examples,
       "selected_not_bilateral_repeat_sample":missing,
       "identical_target_arms_sector_masks":dict(collision),
       "also_explicit_for_subset":dict(omitted),
       "same_arms_controls":cases,
       "scope":"Original bytes only; never an author selector or native acceptance. Bits in a collision label mean same target city, RD type ordinal, and base name, respectively."}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('databases',nargs='+',type=Path)
    print(json.dumps([run(db) for db in p.parse_args().databases],indent=2,sort_keys=True))
