"""Discriminate explicit metric hypotheses; never serialize guessed stock S5 words."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(Path(__file__).resolve().parent))
from stock_metric import catalogue, measures, parcel_bytes

RULES=('nearest','floor','ceil')
BINS=('<1m','1-10m','10-100m','100m-10km')


def admissible_rounding(mm,legs,word):
    if (any(type(a) is not int for a in (mm,legs,word)) or mm<0 or legs<1
            or not 0<=word<2**32):
        raise ValueError('metric evidence domain')
    # Conditional worst-case error for nearest 1e-5-degree vertex grid plus
    # measured geodesic legs rounded to mm. Not a claim about the stock grid.
    pad=legs*1602
    low,high=max(0,10*(mm-pad)),10*(mm+pad)
    ranges={'nearest':(word*3048-1524,word*3048+1524),
            'floor':(word*3048,(word+1)*3048),'ceil':((word-1)*3048,word*3048)}
    return {(rule,minimum) for rule,(a,b) in ranges.items() for minimum in (0,1,2)
            if word>=minimum and max(low,0 if word==minimum else a)<=min(high,b)}


def band(mm):
    for cap,name in zip((1000,10000,100000,10000001),BINS,strict=True):
        if mm<cap:
            return name
    return None


def analyze(path,pin,dist,*,census=False):
    sys.path.insert(0,str(ROOT.parent/'geometry_breakthrough'))
    from decoder import decode_mp0_polylines
    from independent_verify import independent_blocks
    raw=path.read_bytes()
    n=catalogue(raw,pin)
    sample=set(range(0,n,n//127))
    bins={k:Counter(total=0,all_nine_compatible=0,none_compatible=0) for k in BINS}
    for index,_,_,old in independent_blocks(path):
        if index not in sample:
            continue
        new=decode_mp0_polylines(parcel_bytes(raw,index,n))
        if [(r['edge'],r['flags'],r['length_raw'],r['points']) for r in old]!=[
                (r['edge'],r['flags'],r['length_field'],r['coordinates_integer']) for r in new]:
            raise ValueError('independent shape mismatch')
        for row in old:
            mm,_=measures(row['points'],dist)
            name=band(mm)
            if name is None:
                continue
            c=bins[name]
            c['total']+=1
            rules=admissible_rounding(mm,len(row['points'])-1,row['length_raw'])
            c['all_nine_compatible']+=len(rules)==9
            c['none_compatible']+=not rules
            for rule,minimum in rules:
                c[f'{rule}_min_{minimum}']+=1
    proof=dict(sample_parcels=len(sample),bins=dict(bins),reference_sha256=pin,
                native_rounding_verified=False,native_writer=False,release='NO_GO')
    if census:
        words,small=0,Counter()
        shortest={}
        coincident=shaped=0
        for i in range(n):
            payload=parcel_bytes(raw,i,n)
            start,count=unpack_from('<HH',payload,20)
            if start+14*count>len(payload):
                raise ValueError('unexpected S5 extent')
            words+=count
            small_ids=[]
            for j in range(count):
                word=unpack_from('<I',payload,start+14*j+10)[0]
                if word<=7:
                    small[word]+=1
                    small_ids.append(j)
            if not small_ids:
                continue
            shapes=decode_mp0_polylines(payload)
            if len(shapes)!=count:
                raise ValueError('shortest-operand geometry count')
            for j in small_ids:
                row=shapes[j]; points=row['coordinates_integer']
                mm,chord=measures(points,dist)
                word=unpack_from('<I',payload,start+14*j+10)[0]
                if row['length_field']!=word:
                    raise ValueError('shortest operand mismatch')
                item=shortest.setdefault(word,[0,mm,mm])
                item[:]=[item[0]+1,min(mm,item[1]),max(mm,item[2])]
                coincident+=chord==0
                shaped+=len(points)>2
        proof['word_census']=dict(total_words=words,small_words=dict(sorted(small.items())),
                                  shape_mm_ranges=shortest,coincident=coincident,shaped=shaped)
    if sha256(path.read_bytes()).hexdigest()!=pin:
        raise ValueError('stock input changed')
    return proof


if __name__=='__main__':
    import argparse
    from audit import inverse_function
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('stock',type=Path)
    p.add_argument('reviewed_sha256')
    p.add_argument('--census',action='store_true')
    p.add_argument('--library',default='libproj.so.25')
    a=p.parse_args()
    print(json.dumps(analyze(a.stock,a.reviewed_sha256,inverse_function(a.library),census=a.census),
                     sort_keys=True,indent=2))
