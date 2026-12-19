#!/usr/bin/env python3
"""Read-only S5 endpoint-control and reciprocal-copy audit. No map output."""
from argparse import ArgumentParser
from collections import Counter, defaultdict
from hashlib import sha256
import json
from math import cos, floor, hypot, pi
from mmap import mmap, ACCESS_READ
from pathlib import Path
from struct import Struct, iter_unpack, pack, unpack_from
from zlib import decompressobj

SECTOR=2048
ROW=Struct('<4iIHH')
EDGE=Struct('<HIHHI')
RUN=Struct('<Hii')
REGIONS={'CD_7178','CD_7182','CD_7183','CD_7184','CD_7185','CD_7186','CD_7187','CD_7188'}
KNOWN={
    'CD_7178': ('6018955b273fb83966e38937f7b5eb84c37072b5e16fb21f62c5335774800811',
                '1f3ba7e51c099bfc54841b5b48c13e7fa62fe8fdab84d2b28e08b15c2cedb6cf'),
    'CD_7182': ('7e12d7e15ea10bcd82391eb4367f0e6a9861cdc200557c8d80fa099fdae83a28',
                '34271e55f107398f237703a10f4f9c2a453910d0200e46915ff74fd1745aacdd'),
    'CD_7183': ('f905ec9bbb96dd6c8d7701d394aadc180f04604a5f1c801d976229387fccbbb6',
                'a5ec5f9b24f1dc647bc199bd08d8d0ada75623a26ce367aeb406d718a4fe9736'),
    'CD_7184': ('0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd',
                '5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a'),
    'CD_7185': ('ac013b7717698b96147b6c339ef7d75ae61738be0d366a5bd9baf5f8f22ab119',
                '6532140353fb3ec5a0776df9c0115bb00fe46be2c9c8e46041789884320cbf22'),
    'CD_7186': ('58859ac41d4668cc5bb93cbe007881f3ac2bc1a11177ce8f52648c0ce64a996c',
                'd80baf4f2227bd06d87f8815370b14f01562aa8e3bf491aa6db99cd0bfb4c97a'),
    'CD_7187': ('9618e4f43a4954a69084075e26429bf5aa999b77c40b3c4ad1a0dd970683e2e7',
                '9ab8777254e751521e408610c218b1c1085e5b9f71b289c0fdbaafc1c678cf2f'),
    'CD_7188': ('295d5c512eaba4dc8650abe24077bb3281fa0c15d7fd9ddb8f9d7ffa3d5263fb',
                '5af3e6d52e4125d99a3e01113a97764ab333418373db3eddc27a5eb77f72ebbf'),
}

def need(x,m):
    if not x:
        raise ValueError(m)

def dual(b,j,fmt):
    a,=unpack_from('<'+fmt,b,j)
    z,=unpack_from('>'+fmt,b,j+Struct('<'+fmt).size)
    need(a==z,'ISO LE != BE')
    return a

def rec(b):
    return b[33:33+b[32]].split(b';',1)[0], dual(b,2,'I'), dual(b,10,'I'), b[25]

def entries(d,i):
    _,lba,n,fl=i
    need(fl&2 and lba*SECTOR+n<=len(d),'invalid directory')
    b=d[lba*SECTOR:lba*SECTOR+n]
    offs=0
    entries={}
    while offs<len(b):
        k=b[offs]
        if not k:
            offs=(offs//SECTOR+1)*SECTOR
            continue
        need(k>=34 and offs+k<=len(b) and offs%SECTOR+k<=SECTOR,'truncated ISO entry')
        s=b[offs:offs+k]
        need(s[1]==0 and s[26:28]==b'\0\0' and not s[25]&128 and 33+s[32]<=k,'ISO extent layout')
        r=rec(s)
        offs+=k
        if r[0] not in (b'\x00',b'\x01'):
            need(r[0] not in entries,'non-unique ISO entry')
            entries[r[0]]=r
    return entries

def read_iso(iso):
    with iso.open('rb') as f, mmap(f.fileno(),0,access=ACCESS_READ) as d:
        p=d[16*SECTOR:17*SECTOR]
        label=p[40:72].decode('ascii').strip().upper()
        need(label in REGIONS and p[:7]==b'\x01CD001\x01' and dual(p,128,'H')==SECTOR,'not a regional image')
        r=rec(p[156:156+p[156]])
        main=entries(d,r)
        db=entries(d,main[b'DB'])
        mp=[(k,x) for k,x in db.items() if k.endswith(b'.MP0')]
        need(len(mp)==1,'MP0 member ambiguity')
        k,(_,lba,n,fl)=mp[0]
        need(not fl&2 and SECTOR*lba+n<=len(d),'invalid MP0 extent')
        b=d[SECTOR*lba:SECTOR*lba+n]
        pin=(sha256(d).hexdigest(),sha256(b).hexdigest())
    need(pin==KNOWN[label],'unexpected CD or MP0 revision')
    return label,k.decode('ascii'),pin,b

def parcels(b):
    need(b[:13]==b'(*$SIEMENS&^)','unexpected MP0 header')
    n,=unpack_from('<I',b,86)
    need(0<n<=65535 and unpack_from('<H',b,112)[0]==n and 114+n*28<=len(b),'MP0 parcel count')
    for p in range(n):
        *_,at,u,s=ROW.unpack_from(b,114+p*ROW.size)
        need(114+n*ROW.size<=at and 46<=u and s>0 and at+s<=len(b),'MP0 parcel bounds')
        if u==s:
            raw=b[at:at+s]
        else:
            z=decompressobj()
            raw=z.decompress(b[at:at+s],u+1)
            need(len(raw)==u and z.eof and not z.unused_data and not z.unconsumed_tail,'MP0 parcel inflate')
        yield p,raw

def xy_runs(data,n,external):
    coords=[]
    a=0
    fmt=Struct('<hh' if external else '<Hh')
    while a<len(data):
        count,x,y=RUN.unpack_from(data,a)
        a+=RUN.size
        end=a+4*count
        need(end<=len(data) and len(coords)+count+1<=n,'S0/S2 run extent')
        coords.append((x,y))
        for dx,dy in fmt.iter_unpack(data[a:end]):
            x+=dx;y+=dy
            coords.append((x,y))
        a=end
    need(len(coords)==n,'S0/S2 record count')
    return coords

def endpoint_tags(data,n,limit):
    need(len(data)==3*n,'S1/S3 tag record extent')
    tags=defaultdict(list)
    for i,value in iter_unpack('<HB',data):
        need(i<limit,'S1/S3 tag references wrong endpoint domain')
        tags[i].append(value)
    return {i:tuple(values) for i,values in tags.items()}

def parse(raw):
    a=unpack_from('<23H',raw)
    offs=a[:22:2]+(len(raw),)
    counts=a[1:22:2]
    need(offs[0]==46 and offs==tuple(sorted(offs)) and offs[10]+a[22]==offs[11],'parcel section extents')
    sec=lambda i: raw[offs[i]:offs[i+1]]
    local,extern=(xy_runs(sec(i),counts[i],i==2) for i in (0,2))
    lt,et=(endpoint_tags(sec(2*j+1),counts[2*j+1],len(xy)) for j,xy in enumerate((local,extern)))
    s5,s10=sec(5),sec(10)
    need(len(s5)==EDGE.size*counts[5],'S5 record extent')
    idx=unpack_from('<'+'H'*(counts[10]+1),s10) if s10 else ()
    need((not idx and not s10) or
         (idx[0]==len(idx)*2 and idx[-1]==len(s10) and all(y>=x and (y-x)%4==0 for x,y in zip(idx,idx[1:]))),'S10 catalogue')
    j=0
    for i,(flags,op,u,v,word) in enumerate(EDGE.iter_unpack(s5)):
        start=(extern if flags&0x1000 else local)[u]
        end=(extern if flags&0x2000 else local)[v]
        points=[start]
        if flags&0x8000:
            need(j+1<len(idx),'missing S10 entry')
            for dx,dy in iter_unpack('<hh',s10[idx[j]:idx[j+1]]):
                x,y=points[-1]
                points.append((x+dx,y+dy))
            j+=1
        points.append(end)
        tags=( (et if flags&0x1000 else lt).get(u,()), (et if flags&0x2000 else lt).get(v,()) )
        yield i,flags,op,(u,v),word,tuple(points),tags
    need(j==counts[10],'orphan S10 entry')

NORTH=29819/8192
EAST=29918/8192
RAD=pi/36000000

def chord(a,b):
    return hypot((b[0]-a[0])*EAST*cos((a[1]+b[1])*RAD),(b[1]-a[1])*NORTH)

def model(path):
    a=[chord(x,y) for x,y in zip(path,path[1:])]
    return sum(floor(q+.5) for q in a), floor(sum(a)+.5)

def shape_sig(path):
    return sha256(pack('<'+'ii'*len(path),*(q for point in path for q in point))).hexdigest()

def detail(p,r,metrics=None):
    k,f,op,ends,L,path,tags=r
    q,after=model(path) if metrics is None else metrics
    return dict(parcel=p,edge=k,flags=f,opaque=op,node_slots=ends,length=L,
                vertices=len(path),geometry_sha256=shape_sig(path),endpoint_tags=tags,
                endpoint_chord=floor(chord(path[0],path[-1])+.5),
                sum_rounded_chords=q,round_total=after)

def compare(iso,details):
    label,member,pin,b=read_iso(iso)
    audit=Counter()
    pairs=Counter()
    diffs=Counter()
    groups=defaultdict(list)
    recip_stats=Counter()
    metric=Counter()
    s=sha256()
    rows=[]
    worst=[]
    max_row=None
    for p,raw in parcels(b):
        audit['parcels']+=1
        a=unpack_from('<23H',raw)
        for j in (0,1,2,3,10):
            audit[f'S{j}_records']+=a[2*j+1]
        first={}
        extern_uses=Counter()
        for r in parse(raw):
            i,f,op,slots,L,path,tags=r
            start,end=path[0],path[-1]
            q,after=model(path)
            bad=q-L
            metric['exact_sum_rounded']+=q==L
            metric['exact_round_total']+=after==L
            metric['within_one_sum_rounded']+=abs(bad)<=1
            metric['within_two_sum_rounded']+=abs(bad)<=2
            metric['sum_abs_error']+=abs(bad)
            if abs(bad)>metric['max_abs_error']:
                metric['max_abs_error']=abs(bad)
                max_row=detail(p,r,(q,after))
            audit['S5_rows']+=1
            audit['S5_S10_flagged']+=bool(f&0x8000)
            audit['S5_foreign_one']+=f&0x3000 in (0x1000,0x2000)
            audit['S5_foreign_both']+=f&0x3000==0x3000
            for j,m in enumerate((0x1000,0x2000)):
                if f&m: extern_uses[slots[j]]+=1
            audit['S5_zero_length']+=L==0
            audit['S5_equal_XY_positive_length']+=start==end and L>0
            audit['S5_equal_XY_positive_length_gt_one']+=start==end and L>1
            audit['S5_length_one']+=L==1
            audit['S5_S10_flagged_empty']+=bool(f&0x8000) and len(path)==2
            audit['S5_endpoints_tagged']+=bool(tags[0] or tags[1])
            if L>audit['max_length']:
                audit['max_length']=L
            k=(start,end)
            original=first.setdefault(k,r)
            if original[4]!=L:
                pairs['length_disagreement_rows_vs_first']+=1
                same=original[5]==path
                same_back=original[5]==path[::-1]
                pairs['same_ordered_full_geometry']+=same
                pairs['same_geometry_up_to_reversal']+=same or same_back
                pairs['same_endpoint_ordinals_and_domains']+=(f&0x3000,slots)==(original[1]&0x3000,original[3])
                pairs['same_flags_and_opaque']+=(f,op)==(original[1],original[2])
                pairs['same_endpoint_tags']+=tags==original[6]
                pairs['zero_length_in_pair']+=0 in (L,original[4])
                a0,b0=model(original[5])
                endpoint=floor(chord(start,end)+.5)
                pairs['endpoints_predict_both']+=original[4]==endpoint==L
                pairs['polylines_predict_both']+=q==L and a0==original[4]
                pairs['polylines_predict_at_least_one']+=q==L or a0==original[4]
                pairs['polylines_predict_correct_difference_not_both']+=q-a0==L-original[4] and q!=L
                pairs['polylines_predict_difference_direction']+=((q-a0)*(L-original[4])>0)
                pairs['polylines_predict_equal_lengths']+=q==a0
                pairs['one_L_is_1']+=min(L,original[4])==1
                pairs['both_have_S10_interiors']+=len(path)>2 and len(original[5])>2
                pairs['one_has_S10_interior']+=(len(path)>2)!=(len(original[5])>2)
                pairs['neither_has_S10_interior']+=len(path)==2==len(original[5])
                gap=L-original[4]; estimate=q-a0
                diffs[str(abs(estimate-gap) if abs(estimate-gap)<5 else '5+')]+=1
                info=dict(p=p,left=detail(p,original,(a0,b0)),right=detail(p,r,(q,after)),
                          observed_delta=gap,polyline_model_delta=estimate,same_path=same,
                          endpoint_coordinates_sha256=shape_sig(k))
                s.update(json.dumps(info,sort_keys=True,separators=(',',':')).encode()+b'\n')
                if details:
                    rows.append(info)
                exceptional=(abs(estimate-gap),p,i,info)
                worst.append(exceptional)
            mode=f&0x3000
            if mode in (0x1000,0x2000):
                side = int(mode==0x1000)
                flip=path[::-1]<path
                normalized=path[::-1] if flip else path
                side^=int(flip)
                groups[normalized].append((p,i,side,L,f,op,tags[::-1] if flip else tags,path==path[::-1],flip))
        audit['S2_unreferenced_slots']+=a[5]-len(extern_uses)
        audit['S2_reused_slots']+=sum(n>1 for n in extern_uses.values())
    e=sha256()
    unmatched=defaultdict(list)
    unmatched_example=[]
    leftover_pairs=[]
    # No length, fitted metric, parcel-local S0/S2 ID or record index is used to choose pairs.
    def compatible(l):
        return len(l)==2 and l[0][0]!=l[1][0] and l[0][2]!=l[1][2] and not(l[0][7] or l[1][7])
    def props(row):
        return row[4]&0xcfff,row[5],row[6],row[8]
    def evaluate(l,by):
        a,b=l
        recip_stats[by+'_pairs']+=1
        recip_stats[by+'_length_agrees']+=a[3]==b[3]
        recip_stats[by+'_length_disagrees']+=a[3]!=b[3]
        recip_stats[by+'_nonrole_flags_agree']+=(a[4]&0xcfff)==(b[4]&0xcfff)
        recip_stats[by+'_opaque_agrees']+=a[5]==b[5]
        recip_stats[by+'_endpoint_tags_agree']+=a[6]==b[6]
        recip_stats[by+'_stored_orientation_agrees']+=a[8]==b[8]
        if a[3]!=b[3]:
            e.update(json.dumps((by,a,b),separators=(',',':')).encode()+b'\n')
    def reduced(path):
        # Strip repeats and interior points of straight runs without changing direction.
        st=[]
        for p in path:
            if st and st[-1]==p:continue
            while len(st)>1:
                a,b=st[-2:]
                u,v=b[0]-a[0],b[1]-a[1]
                x,y=p[0]-b[0],p[1]-b[1]
                if u*y!=v*x or u*x+v*y<=0:break
                st.pop()
            st.append(p)
        return tuple(st)

    for path,l in groups.items():
        if compatible(l):
            evaluate(l,'unique_full_shape')
            continue
        recip_stats['full_shape_unpaired_rows']+=len(l)
        recip_stats['full_shape_unpaired_groups']+=1
        t=defaultdict(list)
        for row in l:
            t[props(row)].append(row)
        for prop,ll in t.items():
            if compatible(ll):
                evaluate(ll,'full_shape_plus_tags_flags_opaque')
            else:
                unmatched[path[0],path[-1],prop].extend((row,path) for row in ll)
    for ll in unmatched.values():
        l=[row for row,path in ll]
        recip_stats['shape_metadata_unpaired_rows']+=len(l)
        if compatible(l):
            a,b=(p for row,p in ll)
            evaluate(l,'unique_endpoints_plus_tags_flags_opaque')
            recip_stats['unpaired_shape_is_collinear_subdivision']+=reduced(a)==reduced(b)
            leftover_pairs.append([dict(parcel=row[0],edge=row[1],length=row[3],vertices=len(path),
                                        shape_sha256=shape_sig(path)) for row,path in ll])
        else:
            recip_stats['endpoints_metadata_remaining_ambiguity_rows']+=len(l)
            if len(unmatched_example)<4:
                unmatched_example.append([dict(parcel=row[0],edge=row[1],length=row[3],vertices=len(path),
                                               side=row[2],shape_sha256=shape_sig(path)) for row,path in ll])
    return dict(scope='read-only same-endpoint ordered groups vs first row in same parcel; geometric balanced reciprocal *candidates*, not source identity',
                label=label,original_iso_sha256=pin[0],mp0_member='DB/'+member,mp0_sha256=pin[1],
                counts=dict(audit),hypothesis_counts=dict(metric),max_metric_error_witness=max_row,
                endpoint_controls=dict(pairs),endpoint_delta_absolute_error_bins=dict(diffs),
                same_endpoints_different_lengths_stream_sha256=s.hexdigest(),
                endpoint_model_worst_delta_witnesses=[x[-1] for x in sorted(worst,reverse=True)[:3]],
                reciprocal_candidates=dict(recip_stats),reciprocal_length_conflict_stream_sha256=e.hexdigest(),
                reciprocal_unique_endpoints_only_witnesses=leftover_pairs[:12],
                reciprocal_remaining_ambiguity_witnesses=unmatched_example,
                **({'endpoint_disagreement_rows':rows} if details else {}))

if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    p.add_argument('iso',type=Path)
    p.add_argument('--details',action='store_true')
    a=p.parse_args()
    print(json.dumps(compare(a.iso,a.details),sort_keys=True,separators=(',',':')))

