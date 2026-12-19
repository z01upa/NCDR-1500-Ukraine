#!/usr/bin/env python3
"""Held-out S5 metric audit: original ISO only; outputs counts, not geometry."""
import argparse, collections, hashlib, json, math, mmap, struct, zlib
from pathlib import Path

CAT=struct.Struct("<4iIHH")
REC=struct.Struct("<HIHHI")
D2=struct.Struct("<hh")
PAIR=struct.Struct("<HH")
SECTOR=2048
RAD=math.pi/18_000_000
MEDIA={
    "CD_7184":"0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd",
    "CD_7186":"58859ac41d4668cc5bb93cbe007881f3ac2bc1a11177ce8f52648c0ce64a996c",
}

def require(condition,message):
    if not condition:
        raise ValueError(message)

def both(m,p,w):
    a=int.from_bytes(m[p:p+w],"little")
    b=int.from_bytes(m[p+w:p+2*w],"big")
    require(a==b,"ISO9660 endian disagreement")
    return a

def entry(m,p):
    size=m[p]
    require(34<=size<=255 and p%SECTOR+size<=SECTOR,"ISO record extent")
    n=m[p+32]
    require(33+n<=size and n and m[p+1]==0 and m[p+26:p+28]==b"\x00\x00" and not m[p+25]&128,
            "ISO record layout")
    a,k=both(m,p+2,4)*SECTOR,both(m,p+10,4)
    require(a+k<=len(m),"ISO member extent")
    return m[p+33:p+33+n].split(b";")[0],a,k,m[p+25]

def directory(m,info):
    _,p,k,f=info
    require(f&2,"not a directory")
    end=p+k; items={}
    while p<end:
        n=m[p]
        if not n:
            p=(p//SECTOR+1)*SECTOR;continue
        require(p+n<=end,"directory extent")
        e=entry(m,p)
        require(e[0] not in items,"duplicate directory name")
        items[e[0]]=e
        p+=n
    return items

class Image:
    def __init__(self,p,expected_iso=None):
        with open(p,"rb") as f: self.m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
        m=self.m;start=16*SECTOR
        require(m[start:start+7]==b"\x01CD001\x01" and both(m,start+128,2)==SECTOR,
                "ISO primary descriptor")
        self.label=m[start+40:start+72].rstrip(b" ").decode("ascii")
        require(self.label in {"CD_%04d"%i for i in range(7178,7189)},"unapproved media label")
        require(self.label!="CD_7190","service media disallowed")
        self.iso=hashlib.sha256(m).hexdigest()
        expected_iso=expected_iso or MEDIA.get(self.label)
        require(expected_iso is not None and self.iso==expected_iso,"exact ISO pin required")
        contents=directory(m,directory(m,entry(m,start+156))[b"DB"])
        matches=[v for k,v in contents.items() if k.endswith(b".MP0") and not v[3]&2]
        require(len(matches)==1,"ambiguous MP0 member")
        name,o,k,_=matches[0];self.name=name.decode()
        self.mp=memoryview(m)[o:o+k]; mp=self.mp
        self.member=hashlib.sha256(mp).hexdigest()
        require(bytes(mp[:13])==b"(*$SIEMENS&^)","MP0 signature")
        n,=struct.unpack_from("<I",mp,86)
        require(n==struct.unpack_from("<H",mp,112)[0] and 0<n and 114+28*n<len(mp),"directory size")
        self.rows=list(CAT.iter_unpack(mp[114:114+CAT.size*n]))
        ordered=sorted((a,a+s) for *_,a,l,s in self.rows)
        require(all(114+28*n<=a<b<=len(mp) for a,b in ordered)
                and all(a[1]<=b[0] for a,b in zip(ordered,ordered[1:])),"parcel extents")
    def decode(self,p):
        *_,a,r,z=self.rows[p]
        x=self.mp[a:a+z]
        if r==z:return bytes(x)
        d=zlib.decompressobj()
        b=d.decompress(x,r+1)
        require(len(b)==r and d.eof and not d.unused_data and not d.unconsumed_tail,"bad zlib extent")
        return b

def coord(s,n,signed):
    at=0; arr=[]
    d=D2 if signed else struct.Struct("<Hh")
    while at<len(s):
        count,x,y=struct.unpack_from("<Hii",s,at);at+=10
        require(at+4*count<=len(s) and len(arr)+count<n,"coordinate run bounds")
        arr.append((x,y))
        for dx,dy in d.iter_unpack(s[at:at+4*count]):
            x+=dx;y+=dy;arr.append((x,y))
        at+=4*count
    require(len(arr)==n,"coordinate count")
    require(signed or all(a[0]<=b[0] for a,b in zip(arr,arr[1:])),"S0 order")
    return arr

def parcel(image,p,checking=False):
    b=image.decode(p); rows=list(PAIR.iter_unpack(b[:44]))
    stops=[a for a,n in rows]+[len(b)]
    nums=[n for a,n in rows]
    require(stops[0]==46 and all(x<=y for x,y in zip(stops,stops[1:])),"subsection bounds")
    s=[memoryview(b)[a:z] for a,z in zip(stops,stops[1:])]
    xy=coord(s[0],nums[0],False); ext=coord(s[2],nums[2],True)
    for q,n in ((1,len(xy)),(3,len(ext))):
        require(len(s[q])==3*nums[q] and all(a<n for a,_ in struct.iter_unpack("<HB",s[q])),"tag endpoint")
    tail,=struct.unpack_from("<H",b,44)
    require(tail==len(s[10]) and len(s[5])==REC.size*nums[5],"S5/S10 extent")
    k=0
    if nums[10]:
        a=struct.unpack_from("<"+"H"*(nums[10]+1),s[10])
        require(a[0]==2*(nums[10]+1) and a[-1]==tail and
                all(x<=y and (y-x)%4==0 for x,y in zip(a,a[1:])),"S10 offsets")
    else:
        a=()
    if checking:
        # Independent S4 incidence check. S4 physical stride is 10 bytes;
        # degree 5–7 consumes an extra 10-byte continuation.
        require(nums[4]==nums[0] and len(s[4])==10*nums[4],"S4 extent")
        i=0; incid={}
        while i<nums[4]:
            j=10*i
            degree=s[4][j]&15
            require(1<=degree<=7,"S4 degree")
            wide=degree>=5
            refs=struct.unpack_from("<"+"H"*degree,s[4],j+(4 if wide else 2))
            side=s[4][j+1] if wide else s[4][j]>>4
            incid[i]=collections.Counter((e,(side>>z)&1) for z,e in enumerate(refs))
            i+=2 if wide else 1
        require(i==nums[4],"S4 continuation extent")
    for e,(f,o,u,v,L) in enumerate(REC.iter_unpack(s[5])):
        f0,f1=bool(f&0x1000),bool(f&0x2000)
        if checking:
            if not f0:
                require(u in incid and incid[u][e,0]==1,"S4 left incidence")
                del incid[u][e,0]
            if not f1:
                require(v in incid and incid[v][e,1]==1,"S4 right incidence")
                del incid[v][e,1]
        path=[(ext if f0 else xy)[u]]
        if f&0x8000:
            require(k<nums[10],"missing S10 shape")
            for dx,dy in D2.iter_unpack(s[10][a[k]:a[k+1]]):
                x,y=path[-1];path.append((x+dx,y+dy))
            k+=1
        path.append((ext if f1 else xy)[v])
        yield e,f,o,L,tuple(path),u,v
    require(k==nums[10] and (not checking or not any(incid.values())),"unclaimed structural entries")

def compare(points):
    # Fixed before UK media were read: baseline from prior BNL/SC work.
    lengths=[math.hypot((x1-x0)*(29918/8192)*math.cos((y0+y1)*RAD/2),
                        (y1-y0)*(29819/8192))
             for (x0,y0),(x1,y1) in zip(points,points[1:])]
    dx=points[-1][0]-points[0][0];dy=points[-1][1]-points[0][1]
    ybar=points[-1][1]+points[0][1]
    return ([sum(math.floor(x+.5) for x in lengths),
             math.floor(math.fsum(lengths)+.5),
             math.floor(math.hypot(dx*(29918/8192)*math.cos(ybar*RAD/2),dy*(29819/8192))+.5)], lengths)

def name_metric(i):return ("rounded_chords","round_after_sum","endpoints_only")[i]
class RegionStats:
    def __init__(self):
        self.n=0;self.ex=[0]*3;self.abs=[0]*3
        self.signed=[0]*3;self.max=[None]*3
        self.resids=collections.Counter()
    def update(self,p,e,L,est):
        self.n+=1
        for i,q in enumerate(est):
            r=q-L;a=abs(r)
            self.ex[i]+=r==0
            self.abs[i]+=a; self.signed[i]+=r
            old=self.max[i]
            if old is None or a>old["absolute"]:
                self.max[i]=dict(absolute=a, observed=L, predicted=q, parcel=p, S5=e)
        self.resids[est[0]-L]+=1
    def report(self):
        def q95():
            want=math.ceil(self.n*.95)
            k=0
            a=collections.Counter()
            for r,n in self.resids.items():a[abs(r)]+=n
            for v,n in sorted(a.items()):
                k+=n
                if k>=want:return v
            return None
        n=self.n
        return dict(n=n,models={name_metric(i):dict(exact=self.ex[i],absolute_sum=self.abs[i],signed_sum=self.signed[i],
                    max=self.max[i]) for i in range(3)},rounded_chords_residual=dict(
                    negative=sum(v for k,v in self.resids.items() if k<0),
                    positive=sum(v for k,v in self.resids.items() if k>0),
                    within_1=sum(v for k,v in self.resids.items() if abs(k)<=1),
                    within_2=sum(v for k,v in self.resids.items() if abs(k)<=2),
                    within_10=sum(v for k,v in self.resids.items() if abs(k)<=10),
                    within_100=sum(v for k,v in self.resids.items() if abs(k)<=100),
                    within_1000=sum(v for k,v in self.resids.items() if abs(k)<=1000),
                    median_sign_interval={str(k):self.resids[k] for k in range(-4,5)},abs_q95=q95()))

def run(image,stride,checking):
    stats=collections.defaultdict(RegionStats)
    fixed=collections.Counter()
    endpoint_relations=collections.Counter()
    metadata_groups=collections.defaultdict(list)
    point_owners=collections.defaultdict(set)
    vmin=(2**32,None);vmax=(-1,None)
    for p in range(0,len(image.rows),stride):
        for e,f,o,L,path,u,v in parcel(image,p,checking):
            modes=f&0x3000; t0,t1=path[0],path[-1]
            if modes in (0x1000,0x2000):
                # Opposite endpoint locality, not arbitrary coinciding roads.
                metadata_groups[path,f&~0x3000,o].append((p,e,L,modes,u,v))
                if modes==0x1000:
                    point_owners[t1].add((p,v))
                else:
                    point_owners[t0].add((p,u))
            est, chord=compare(path)
            stats["all"].update(p,e,L,est)
            stats["straight" if len(path)==2 else "curved"].update(p,e,L,est)
            if t0==t1:
                stats["equal_endpoints"].update(p,e,L,est)
                if L>0 and not any(chord):
                    fixed["nonzero_length_inside_all_identical_points"]+=1
            elif modes:
                stats["foreign_endpoint"].update(p,e,L,est)
            if L<=16:stats["short_1_through_16" if L else "zero_encoded"].update(p,e,L,est)
            if L>65535:stats["greater_than_u16"].update(p,e,L,est)
            if L<vmin[0]:vmin=(L,[p,e])
            if L>vmax[0]:vmax=(L,[p,e])
    for (path,flag,o),arr in metadata_groups.items():
        A=[x for x in arr if x[3]==0x1000];B=[x for x in arr if x[3]==0x2000]
        if not A or not B:continue
        if len(A)!=1 or len(B)!=1:
            endpoint_relations["ambiguous_metadata_groups"]+=1;continue
        a,b=A[0],B[0]
        if a[0]==b[0]:endpoint_relations["single_parcel_cross_reference_group"]+=1;continue
        endpoint_relations["unique_complementary_exact_shape_and_flags"]+=1
        if a[2]!=b[2]:
            endpoint_relations["same_ordered_shape_same_flags_different_word"]+=1
            if "witness" not in fixed:
                # coordinates not published
                fixed["witness"]=[list(a[:4]),list(b[:4])]
        if (point_owners[path[0]]=={(b[0],b[4])} and point_owners[path[-1]]=={(a[0],a[5])}):
            endpoint_relations["exact_pair_and_unique_external_incidence_heads"]+=1
            if a[2]!=b[2]:endpoint_relations["strict_pair_word_disagreement"]+=1
    return {
        "scope":"independent offline MP0 parse and predeclared UK edition holdout, no writer or native acceptance",
        "label":image.label,"iso_sha256":image.iso,"member":image.name,"member_sha256":image.member,
        "parcel_total":len(image.rows),"sample_stride":stride,"independent_S4_incidence_check":checking,
        "scores":{k:v.report() for k,v in sorted(stats.items())},
        "record_length_min_max":[vmin,vmax],"additional_controls":dict(fixed),
        "reciprocal_candidates":dict(endpoint_relations),
        "counter_checks":{"matched_ordered_full_geometry_and_nonlocality_metadata":True,
                 "unique_heads_scope":"S4 heads observed as local endpoints in complementary-copy candidate domain; not independent source identity"},
        "author_metric_proven":False,"release":"NO_GO"
    }

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("iso",type=Path);p.add_argument("--iso-sha256",required=True)
    p.add_argument("--stride",type=int,default=1)
    p.add_argument("--skip-s4",action="store_true",help="omit independently checked S4 incidence")
    a=p.parse_args()
    require(a.stride>=1,"invalid stride")
    print(json.dumps(run(Image(a.iso,a.iso_sha256),a.stride,not a.skip_s4),sort_keys=True,indent=2))
if __name__=="__main__":main()

