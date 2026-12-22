"""Predeclared diagnostic alternatives, parameter-free, independent of stored length.
Candidate A: lift each residue nearest the chord fraction i/n (equal vertex cadence hypothesis).
Candidate B: minimize largest chord in the same admissible envelope; break ties by total unrounded length.
Both preserve immutable endpoints and measured residues. No S10 writer, no permission.
"""
import math,collections,json
from itertools import product
from pathlib import Path
from metric_control_031 import exact_chord,shortest,raw
def layers(g):
    first,last=g[0],g[-1];out=[[first]]
    for v in g[1:-1]:
        xys=[]
        for a,b,z in zip(first,last,v):
            lo=min(a,b)-32768;hi=max(a,b)+32768
            ks=range(-((z-lo)//65536),(hi-z)//65536+1)
            xys.append(sorted({z}|{z+k*65536 for k in ks}))
        out.append(list(product(*xys)))
    return out+[[last]]
def predict(g):
    pools=layers(g);m=len(g)-1
    interp=[min(pool,key=lambda p:(sum((m*x-(m-i)*a-i*b)**2 for x,a,b in zip(p,g[0],g[-1])),p)) for i,pool in enumerate(pools)]
    bottleneck=[0.]; costs=[]
    for a,b in zip(pools,pools[1:]):
        dd=[[exact_chord(u,v) for u in a] for v in b];costs.append(dd)
        bottleneck=[min(max(prev,d) for prev,d in zip(bottleneck,row)) for row in dd]
    # Two passes necessary: raising a later bottleneck can change which smaller-prefix cost wins.
    cap=bottleneck[0];score=[0.];backs=[]
    for dd in costs:
        step=[min(((prev+d,i) for i,(prev,d) in enumerate(zip(score,row)) if d<=cap),default=(math.inf,-1)) for row in dd]
        score=[v for v,i in step];backs.append([i for v,i in step])
    if not math.isfinite(score[0]):raise ValueError('no admissible minimax path')
    best=[g[-1]];i=0
    for pool,row in zip(reversed(pools[:-1]),reversed(backs)):
        i=row[i];best.append(pool[i])
    return tuple(raw(v) for v in (g,shortest(g),interp,tuple(reversed(best))))
def run(private,out):
    allcases={}; cache={}
    for pin in sorted(private.glob('*.pin')):
        ed=pin.stem;cases=[]
        for line in (private/(ed+'.private')).open():
            p,e,L,ext,ni,old,new,eligible,*g=line.split()
            if eligible!='1':continue
            g=tuple(tuple(map(int,s.split(','))) for s in g);key=min(g,g[::-1])
            if g not in cache:cache[g]=predict(g)
            rawp,short,frac,bal=cache[g];assert rawp==int(new)
            cases.append((key,int(L),(rawp,short,frac,bal)))
        allcases[ed]=cases
    training={g for g,_,_ in allcases.get('CD_7184',[])}
    training_endpoints={x for g in training for x in (g[0],g[-1])}
    result={};names=['raw','shortest_envelope','equal_fraction','minimax_chord_then_sum']
    for ed,cases in allcases.items():
        subsets={'all_eligible':cases}
        if ed!='CD_7184':
            subsets['canonical_shape_absent_in_BNL_eligible']=[r for r in cases if r[0] not in training]
            independent=[r for r in cases if r[0][0] not in training_endpoints and r[0][-1] not in training_endpoints]
            # Count once per identical held-out shape/target across copied physical rows.
            seen_exact=set(); unique=[]
            for r in independent:
                if (r[0],r[1]) not in seen_exact:unique.append(r);seen_exact.add((r[0],r[1]))
            subsets['no_shared_endpoint_with_BNL_eligible_unique_shape_target']=unique
        for subset,ss in subsets.items():
            origmiss=[r for r in ss if r[1] not in r[2][:2]]
            result[ed+'/'+subset]=dict(physical_rows=len(ss),canonical_geometries=len({r[0] for r in ss}),
                exact={n:sum(r[1]==r[2][i] for r in ss) for i,n in enumerate(names)},
                unresolved_after_raw_or_shortest=len(origmiss),unresolved_after_all_four=sum(r[1] not in r[2] for r in origmiss),
                newly_exact_on_two_model_residuals={n:sum(r[1]==r[2][i] for r in origmiss) for i,n in enumerate(names[2:],2)},
                baseline_exact_lost_by_each={n:sum(r[1]==r[2][0] and r[1]!=r[2][i] for r in ss) for i,n in enumerate(names)},
                summed_absolute_error={n:sum(abs(r[1]-r[2][i]) for r in ss) for i,n in enumerate(names)})
    d=dict(models=names,candidate_geometry='temporary; no generated or exported OEM coordinates',results=result,scope='Exact shape, orientation-normalized, eligible candidate cohort, not universal coverage. Counterfactual best of models is an upper bound, not a classifier.',release=False)
    (out/'S10-ALTERNATIVE-SHAPES-031.json').write_text(json.dumps(d,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':
    import sys
    run(*(Path(x) for x in sys.argv[1:]))
