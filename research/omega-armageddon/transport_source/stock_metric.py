"""Independent complete-shape discrimination of stock MP0 distance scales."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import sys
import zlib

ROOT=Path(__file__).resolve().parents[1]


def measures(points,dist):
    ps=[(y/100000,x/100000) for x,y in points]
    return sum(dist(a,b) for a,b in zip(ps,ps[1:])),dist(ps[0],ps[-1])


def score(c,mm,chord,word,next_word):
    if not 100000<=mm<=10000000 or chord<1 or not word:
        return None
    c['qualifying']+=1
    tol=max(5000,mm*.02)
    fits=lambda value: abs(value-mm)<=tol
    for k,pred in (('feet',304.8*word),('metres',1000*word),('decimetres',100*word),
                   ('thirds',1000*word/3),('shuffled_feet',304.8*next_word)):
        c[k]+=fits(pred)
    if mm>=chord+15000:
        c['curves']+=1
        c['curves_fit_full_feet']+=fits(304.8*word)
        c['curves_fit_chord_feet']+=abs(304.8*word-chord)<=tol
    return fits(304.8*word)


def catalogue(raw,pin):
    if sha256(raw).hexdigest()!=pin or raw[:13]!=b'(*$SIEMENS&^)':
        raise ValueError('stock revision')
    n=unpack_from('<I',raw,86)[0]
    if n<127 or len(raw)<114+28*n:
        raise ValueError('insufficient stock parcels')
    return n


def parcel_bytes(raw,i,n):
    start,plain,packed=unpack_from('<IHH',raw,114+24*i+16)
    if start<114+28*n or packed<=0 or start+packed>len(raw):
        raise ValueError('stock compressed parcel extent')
    d=zlib.decompressobj()
    parcel=d.decompress(raw[start:start+packed],plain+1)
    if len(parcel)!=plain or not d.eof or d.unused_data or d.unconsumed_tail:
        raise ValueError('stock parcel decompression')
    return parcel


def analyze(path,pin,dist,witnesses=None,*,equal_xy_sample=False):
    sys.path[:0]=[str(ROOT.parent/'geometry_breakthrough'),str(ROOT/'factory')]
    from decoder import decode_mp0_polylines
    from independent_verify import independent_blocks
    from tools.NCDR224_INDEPENDENT_VERIFIER import read
    raw=path.read_bytes()
    n=catalogue(raw,pin)
    samples=set(range(0,n,n//127))
    c,exceptions=Counter(),Counter()
    for block,_,_,rows in independent_blocks(path):
        if block not in samples:
            continue
        decoded=decode_mp0_polylines(parcel_bytes(raw,block,n))
        if [(r['edge'],r['flags'],r['length_raw'],r['points']) for r in rows]!=[
                (r['edge'],r['flags'],r['length_field'],r['coordinates_integer']) for r in decoded]:
            raise ValueError('independent shape mismatch')
        c['parcels']+=1
        for i,r in enumerate(rows):
            c['read']+=1
            mm,chord=measures(r['points'],dist)
            word=r['length_raw']
            if score(c,mm,chord,word,rows[(i+1)%len(rows)]['length_raw']) is False:
                exceptions[(r['flags'],len(r['points']),mm,round(word*304.8))]+=1
    if c['parcels']!=len(samples) or sha256(path.read_bytes()).hexdigest()!=pin:
        raise ValueError('missing sample or changed stock source')
    result=dict(reference_sha256=pin,observations=dict(c),exceptions=[
        dict(flags=hex(f),vertices=v,full_mm=mm,scaled_mm=sm,count=k)
        for (f,v,mm,sm),k in sorted(exceptions.items())],native_rounding_verified=False,release='NO_GO')
    if witnesses is not None:
        chosen=defaultdict(dict)
        for row in witnesses:
            chosen[row['parcel']][row['s5_ordinal']]=row
        found=[]
        for block, group in sorted(chosen.items()):
            payload=parcel_bytes(raw,block,n)
            graph=read(payload)
            shapes=decode_mp0_polylines(payload)
            for index,w in sorted(group.items()):
                e=graph['edges'][index]
                (fa,a),(fb,b)=e['ends']
                if (fa or fb or a==b or graph['coordinates'][a]!=graph['coordinates'][b]
                        or sha256(payload).hexdigest()!=w['payload_sha256']
                        or e['length_word']!=w['s5_raw_length_word']):
                    raise ValueError('exact equal-XY witness mismatch')
                points=shapes[index]['coordinates_integer']
                mm,chord=measures(points,dist)
                if chord:
                    raise ValueError('equal-XY witness is not closed')
                found.append((mm,len(points)-2,round(abs(mm-e['length_word']*304.8))))
        if len(found)!=len(witnesses) or not found:
            raise ValueError('incomplete witnessed loops')
        result['equal_xy_witnesses']=dict(count=len(found),full_mm_range=[min(r[0] for r in found),max(r[0] for r in found)],
            interior_range=[min(r[1] for r in found),max(r[1] for r in found)],
            max_scale_error_mm=max(r[2] for r in found))
    if equal_xy_sample:
        found=[]
        sample=sorted({(2*i+1)*n//1024 for i in range(512)})
        for block in sample:
            payload=parcel_bytes(raw,block,n)
            graph=read(payload)
            matching=[]
            for i,e in enumerate(graph['edges']):
                (fa,a),(fb,b)=e['ends']
                if not fa and not fb and a!=b and graph['coordinates'][a]==graph['coordinates'][b]:
                    matching.append(i)
            if not matching:
                continue
            shapes=decode_mp0_polylines(payload)
            for i in matching:
                pts=shapes[i]['coordinates_integer']
                mm,chord=measures(pts,dist)
                if chord:
                    raise ValueError('equal-XY candidate is not closed')
                found.append((mm,len(pts)-2,round(abs(mm-graph['edges'][i]['length_word']*304.8))))
        result['equal_xy_independent_sample']=dict(parcels=len(sample),count=len(found),
             full_mm_range=[min(r[0] for r in found),max(r[0] for r in found)] if found else None,
             interior_range=[min(r[1] for r in found),max(r[1] for r in found)] if found else None,
             max_scale_error_mm=max(r[2] for r in found) if found else None)
    return result


if __name__=='__main__':
    import argparse
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    from audit import inverse_function
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('stock',type=Path)
    p.add_argument('reviewed_sha256')
    p.add_argument('--bnl-witnesses',type=Path)
    p.add_argument('--equal-xy-sample',action='store_true')
    p.add_argument('--library',default='libproj.so.25')
    a=p.parse_args()
    witnesses=json.loads(a.bnl_witnesses.read_bytes())['witnesses'] if a.bnl_witnesses else None
    print(json.dumps(analyze(a.stock,a.reviewed_sha256,inverse_function(a.library),witnesses,equal_xy_sample=a.equal_xy_sample),indent=2,sort_keys=True))
