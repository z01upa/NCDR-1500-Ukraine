"""Conditional independent descriptor oracle for mixed pages, without reading bit 15 to classify.
If exactly the S10 catalogue count of S5s contradict the established direct metric, those records must exhaust the shape slots under the observed 0-or-1-shape-per-row grammar. All others are *then* direct; chord agreement alone never implies direct. The prior metric was calibrated on earlier original corpora; this is not a newly blind proof of it.
"""
import argparse, collections, hashlib, json, math, struct
from pathlib import Path
from s5_corpus_031 import check,compact,dump
from s5_matched_tiles_031 import image
def run(base,p,work):
    h,im=image(base,p); rows=[];counts=collections.Counter(); rad=math.pi/18000000
    for i,bbox in enumerate(im.rows):
        b=im.decode(i);t=list(h.PAIR.iter_unpack(b[:44]));n,s=t[5][1],t[10][1]
        if not 0<s<n or (s>4 and n>24):continue
        xy=[h.coord(b[t[ix][0]:t[ix+1][0]],t[ix][1],ix==2) for ix in (0,2)]
        data=[];nforce=0
        for f,_,u,v,metric in h.REC.iter_unpack(b[t[5][0]:t[6][0]]):
            a=xy[(f>>12)&1][u];c=xy[(f>>13)&1][v]
            dx,dy=abs(a[0]-c[0]),abs(a[1]-c[1]);mean=(a[1]+c[1])//2
            dist=math.hypot(dx*math.cos(mean*rad)*6378137.0,dy*6356752.3)*rad*(3937/1200)
            # Competing scalar variants near half a unit do not determine a class; keep a generous margin independent of the target.
            valid=a!=c and min(a[1],c[1])>=0 and max(a[1],c[1])<=9000000 and dx<=373771 and dy<=158907 and dist>=1.5 and dist<812459.5 and abs(dist%1-.5)>0.0001
            forced=valid and int(dist+.5)!=metric
            data.append((compact(sorted((a,c))).hex(),int(forced),f));nforce+=int(forced)
        counts['eligible_mixed_pages']+=1
        if nforce>s:counts['invalid_excess_forced_shapes']+=1;continue
        if nforce!=s:counts['not_saturated']+=1;continue
        counts['saturated']+=1
        rows.append({'bbox':list(bbox[:4]),'rows':data})
    im.mp.close();dump(work/(im.label+'.sat-private.json'),{'rows':rows,'scope_counts':dict(counts)})
def combine(work,out):
    import sqlite3
    train='EUZ-2956';j={p.name.split('.')[0]:json.loads(p.read_text()) for p in work.glob('*.sat-private.json')};training=j[train]['rows']
    seen={e for row in training for e,_,_ in row['rows']};bb={tuple(row['bbox']) for row in training}
    with sqlite3.connect('file:'+str((work/(train+'.private.sqlite')).resolve())+'?immutable=1',uri=True) as t:
        seen.update(e.hex() for e, in t.execute('select distinct ends from obs'))
    for row in json.loads((work/(train+'.pure-private.json')).read_text()):
        bb.add(tuple(row['bbox']));seen.update(e for e,_,_ in row['rowdata'])
    # Holdouts are grouped by undirected geometry including the source endpoints. Exact copies between distinct holdout regions are removed in stable order too.
    unique=collections.Counter(); cohort={}; seen_hold=set(); pages_hold=set()
    for key,v in sorted(j.items()):
        c=collections.Counter(v['scope_counts']);compare=[0]*32
        for row in v['rows']:
            if key==train:continue
            es={e for e,_,_ in row['rows']};b=tuple(row['bbox'])
            if b in bb or es&seen: c['excluded_training_overlap']+=1;continue
            if b in pages_hold or es&seen_hold:c['excluded_prior_holdout_overlap']+=1;continue
            pages_hold.add(b);seen_hold.update(es);c['deduplicated_test_parcels']+=1
            for _,positive,flags in row['rows']:
                c['oracle_shaped' if positive else 'oracle_straight']+=1
                c['bit15_disagreements']+=int(bool(flags&0x8000)!=bool(positive))
                for k in range(16):
                    bval=(flags>>k)&1;compare[k]+=bval!=positive;compare[16+k]+=(1-bval)!=positive
        for key2 in ('deduplicated_test_parcels','oracle_shaped','oracle_straight','bit15_disagreements','invalid_excess_forced_shapes'):unique[key2]+=c.get(key2,0)
        cohort[key]={'counts':dict(c),'model_disagreements':({('bit_' if k<16 else 'inverse_bit_')+str(k%16):v for k,v in enumerate(compare)} if c['deduplicated_test_parcels'] else None)}
    dump(out/'S5-SATURATION-ORACLE-031.json',{'design':__doc__,'predeclared_small_mixed_page_selection':'0<nS10<nS5 and (nS10<=4 or nS5<=24). Compare chord only within domain of the prior direct metric; exclude near-half boundaries as shape witnesses. Distribution not representative. Entire pages with any common canonical endpoint pair or same pure/saturated training bbox excluded. Same bbox or endpoint overlap between retained holdout pages also rejected in stable order.','inference_limit':'Does not establish source/OEM road equivalence, assign missing routing flags or generate positive S10 author geometry. The accepted domain is a conditional consistency test of two prior format propositions, not a device launch.','deduplicated_totals':dict(unique),'volumes':cohort})
if __name__=='__main__':
    q=argparse.ArgumentParser();q.add_argument('mode');q.add_argument('base',type=Path);q.add_argument('work',type=Path);q.add_argument('path',type=Path);a=q.parse_args()
    if a.mode=='scan':run(a.base,a.path,a.work)
    else:combine(a.work,a.path)
