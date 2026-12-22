"""Direct known-class controls: an independent zero/all S10 directory has no row-assignment ambiguity."""
import argparse, hashlib,json,struct,sys
from collections import Counter
from pathlib import Path
from s5_corpus_031 import D,check,compact,dump,pins,U16
def scan(base,file,work):
    sys.path.insert(0,str(base/D/'map_factory_001')); import heldout_uk as h
    with file.open('rb') as fp: import mmap; mm=mmap.mmap(fp.fileno(),0,access=mmap.ACCESS_READ)
    pin=hashlib.sha256(mm).hexdigest();lab=pins(base)[pin]
    class I:decode=h.Image.decode
    im=I();im.mp=mm;n=U16.unpack_from(mm,112)[0];im.rows=list(h.CAT.iter_unpack(mm[114:114+24*n]));rows=[]
    for k in range(n):
        b=im.decode(k);T=list(h.PAIR.iter_unpack(b[:44]));ns,nt=T[5][1],T[10][1]
        if not ns or nt not in (0,ns):continue
        node=[h.coord(b[T[i][0]:T[i+1][0]],T[i][1],i==2) for i in (0,2)]
        first=U16.unpack_from(b,T[10][0])[0] if len(b)-T[10][0]>=2 else None
        data=[]
        for f,_,u,v,_ in h.REC.iter_unpack(b[T[5][0]:T[6][0]]):
            end=(node[(f>>12)&1][u],node[(f>>13)&1][v])
            data.append((compact(sorted(end)).hex(),f,nt!=0))
        rows.append({'bbox':list(im.rows[k][:4]),'parcel':k,'rowdata':data,'s10count':nt,'size':len(b)-T[10][0],'first':first})
    dump(work/(lab+'.pure-private.json'),rows)
def combine(work,out):
    snaps={p.name.split('.')[0]:json.loads(p.read_text()) for p in work.glob('*.pure-private.json')}
    training=snaps['EUZ-2956'];seen={e for p in training for e,_,_ in p['rowdata']}
    trainbox={tuple(p['bbox']) for p in training}; stats={}
    # Hold out every canonical endpoint pair in training (all no-/all-shape train pages and all mixed sampled train pages).
    import sqlite3
    with sqlite3.connect('file:'+str((work/'EUZ-2956.private.sqlite').resolve())+'?immutable=1',uri=True) as db:
        seen.update(x.hex() for x, in db.execute('select distinct ends from obs'))
    for key,vol in sorted(snaps.items()):
        if key=='EUZ-2956':continue
        c=Counter(); candidates=[0]*32;independent_pages=Counter()
        for p in vol:
            c['pure_parcels_before_filter']+=1
            if tuple(p['bbox']) in trainbox: c['same_training_pure_bbox']+=1;continue
            if any(e in seen for e,_,_ in p['rowdata']): c['overlapping_training_sample_endpoint']+=1;continue
            for e,f,pos in p['rowdata']:
                c['known_positive' if pos else 'known_negative']+=1
                c['bit15_mismatches']+=int(bool(f&0x8000)!=pos)
                for b in range(16):
                    g=bool(f&(1<<b));candidates[b]+=int(g!=pos);candidates[b+16]+=int((not g)!=pos)
            k='empty' if not p['s10count'] else 'all_positive'
            independent_pages[k]+=1
            if not p['s10count']: c['empty_table_not_single_LE16_terminal_2']+=int((p['size'],p['first'])!=(2,2))
        stats[key]={'counts':dict(c),'pages_with_no_training_overlap':dict(independent_pages),'mismatched_rows_for_bit_polarity_model':({('bit_' if j<16 else 'inverted_bit_')+str(j%16):v for j,v in enumerate(candidates)} if sum(independent_pages.values()) else None)}
    dump(out/'S5-PURE-CONTROLS-031.json',{'training':'EUZ-2956 pure parcels, with sampled mixed training endpoints additionally excluded','heldout_by_edition':stats,'independence':'Whole pure parcels sharing a training pure bbox or any training observed unordered endpoints are removed; orientation swaps do not escape that filter. Do not add physical duplicate controls across editions as independent replications. Only all-S10 or zero-S10 parcels with nonzero S5 count. Reading section count to label rows is independent of the tested shape bit under the previously established 0/1 shape per S5 contract. Unselected training geography is not part of model fitting.'})
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('mode');p.add_argument('base',type=Path);p.add_argument('work',type=Path);p.add_argument('path',type=Path);a=p.parse_args()
    if a.mode=='scan':scan(a.base,a.path,a.work)
    else:combine(a.work,a.path)
