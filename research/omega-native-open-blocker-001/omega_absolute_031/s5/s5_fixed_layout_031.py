"""Natural control from the 287 relocated witnesses: hold fixed *entire* ordinary S0/S2/S4/S10 geometry+incidence sections, all shape flags in the page, physical ordinal and both endpoint slots. Does the S5 prefix still change?
Compare five preselected source pairs with differing coverage grids, not all permutations. Reports physical matched observations, never treating duplicate original geometry as independent trials."""
import argparse,collections,hashlib,sys
from pathlib import Path
import numpy as np
from s5_matched_tiles_031 import image
from s5_corpus_031 import dump,check
DT=np.dtype([('f','<u2'),('opaque','<u4'),('u','<u2'),('v','<u2'),('L','<u4')])
PAIRS=(('EUZ','CD_7183'),('EUZ','CD_7184'),('CD_7185','CD_7186'),('CD_7187','CD_7188'),('CD_7178','CD_7182'))
def parts(h,b):
    t=list(h.PAIR.iter_unpack(b[:44])); end=[r[0] for r in t]+[len(b)];r=[memoryview(b)[a:z] for a,z in zip(end,end[1:])]
    return t,r
def pair(base,p,a,b):
    h,im=image(base,p/(a+'.MP0'));_,jm=image(base,p/(b+'.MP0'))
    aa=collections.defaultdict(list);bb=collections.defaultdict(list);c=collections.Counter()
    for ii,di in ((im,aa),(jm,bb)):
        for k,v in enumerate(ii.rows):di[v[:4]].append(k)
    for box in aa.keys()&bb.keys():
        if len(aa[box])!=1 or len(bb[box])!=1:continue
        c['unique_shared_bbox']+=1
        ra=im.decode(aa[box][0]);rb=jm.decode(bb[box][0])
        if ra==rb: c['byte_identical_page_omitted']+=1;continue
        ta,sa=parts(h,ra);tb,sb=parts(h,rb)
        if any(ta[k][1]!=tb[k][1] or sa[k]!=sb[k] for k in [0,2,4,10]) or ta[5][1]!=tb[5][1]:continue
        A=np.frombuffer(sa[5],DT);B=np.frombuffer(sb[5],DT);check(len(A)==len(B)==ta[5][1],'S5 extent')
        if not np.all((A['f']&0xb000)==(B['f']&0xb000)):continue
        good=(A['u']==B['u'])&(A['v']==B['v'])&(A['L']==B['L'])
        c['changed_pages_same_required_sections_and_domains']+=1
        c['fully_controlled_physical_rows']+=int(np.count_nonzero(good))
        d1=((A['f']&0x4fff)!=(B['f']&0x4fff));d2=A['opaque']!=B['opaque']
        c['unresolved_word_changes']+=int(np.count_nonzero(good&d1))
        c['following_four_byte_changes']+=int(np.count_nonzero(good&d2))
        c['prefix_unchanged']+=int(np.count_nonzero(good&~(d1|d2)))
        c['pages_with_conditional_prefix_counterexample']+=int(np.any(good&(d1|d2)))
    im.mp.close();jm.mp.close()
    return dict(editions=[a,b],counts=dict(c))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('base',type=Path);p.add_argument('ordinary_mp0_directory',type=Path);p.add_argument('out',type=Path);a=p.parse_args()
    rows=[pair(a.base,a.ordinary_mp0_directory,x,y) for x,y in PAIRS]
    dump(a.out,dict(pairs=rows,selection=__doc__,exact_controls='Unique shared parcel catalogue bbox in each file; omit identical decoded pages. Require equal S0/S2/S4/S10 bytes AND section counts, equal S5 count and equal known type+shape bits for every physical S5 slot. At compared slot, require both physical point indices and stored metric identical. All positive S10 ranks then agree. Unknown +0 and +2…5 compared last, not part of sample selection.',interpretation='Any counterexample refutes sufficiency of all fixed ordinary observations for that prefix. Zero counterexamples means no contradiction in the compared set. Neither case establishes field meanings, rules for generating new roads, or native acceptance.'))
