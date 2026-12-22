"""Anonymous rowwise diagnostics of the 25 unresolved Scandinavia cases, no raw/relative coordinates, map locators, IDs, original bytes or waypoints."""
from collections import defaultdict
from itertools import pairwise
from pathlib import Path
from math import floor
import json
from metric_control_031 import shortest,quant_bound,raw,exact_chord
from shape_alternatives_031 import predict
def records(path):
    for l in path.open():
        p,e,S,ext,intr,q13,correct,elig,*xy=l.split()
        if elig!='1':continue
        g=tuple(tuple(map(int,v.split(','))) for v in xy)
        yield {'shape':g,'key':min(g,g[::-1]),'word':int(S),'external':int(ext),'interiors':int(intr),'Q13':int(q13),'correct':int(correct)}
def profiles(private,out):
    training={r['key'] for r in records(private/'CD_7184.private')}; training_ends={e for g in training for e in (g[0],g[-1])}
    groups=defaultdict(list)
    for r in records(private/'CD_7186.private'):
        g,k,W=r['shape'],r['key'],r['word']
        if k in training:continue
        cand=shortest(g);r0,r1,r2,r3=predict(g);assert r0==r['correct'] and r1==raw(cand)
        if W in (r0,r1):continue
        shapes=(g,cand)
        dif=lambda f: [f(s)-W for s in shapes]
        precision=[abs(raw(s)-W)-quant_bound(s) for s in shapes]
        once=dif(lambda s:floor(sum(exact_chord(a,b) for a,b in pairwise(s))+.5))
        frac=dif(lambda s:sum(floor(exact_chord(a,b,False)+.5) for a,b in pairwise(s)))
        row={'interior_vertex_count':r['interiors'],'observed_external_ends':r['external'],'end_class':'both_local' if not r['external'] else 'has_external',
             'formula_error_signed_predicted_minus_stored':{'Q13_as_decoded':r['Q13']-W,'direct_metric_per_chord_as_decoded':r0-W,'shortest_eligible_lift':r1-W,'equal_vertex_cadence_lift':r2-W,'minimax_then_minimum_sum_lift':r3-W},
             'hypothesis_source_precision':{'same_original_vertices_and_at_most_half_E5_per_axis':'REJECTED_FOR_BOTH_PATHS' if min(precision)>0 else 'NOT_EXCLUDED',
                 'min_excess_absolute_units_beyond_conservative_bound':min(precision),'fractional_mid_latitude_errors':frac,'round_once_instead_of_per_chord_errors':once,
                 'historic_source_coordinates':'NOT_OBSERVED; coarser precision or different vertices not tested'},
             'hypothesis_historic_length':{'stored_word_used_as_prediction_input':False,'independent_historic_source_length':'NOT_OBSERVED','source_compilation_rule':'UNRESOLVED; cannot infer geometry from stored length'},
             'hypothesis_shape_representation':{'raw_s10_shape':'REJECTED_EXACT','shortest_eligible_lift':'REJECTED_EXACT','equal_cadence':'EXACT' if r2==W else 'REJECTED_EXACT','minimax_then_sum':'EXACT' if r3==W else 'REJECTED_EXACT',
                  'unseen_historical_vertices':'UNRESOLVED; discrepancy does not establish extra vertices'},
             'hypothesis_external_endpoint':{'observed_only':True,'required_for_this_class':False,'explains_error':None,
                  'interpretation':'association only' if r['external'] else 'counterexample: external endpoint not necessary'},
             'endpoint_pair_disjoint_from_BNL_eligible_vertices':all(z not in training_ends for z in (g[0],g[-1])),'native_generation':'HELD'}
        groups[k].append(row)
    cases=[];idx=0
    # Internal absolute shape key breaks equal diagnostic signatures only. No corresponding source locator is emitted.
    group_order=sorted(groups,key=lambda k:(min((r['interior_vertex_count'],tuple(r['formula_error_signed_predicted_minus_stored'].values())) for r in groups[k]),k))
    for j,k in enumerate(group_order,1):
        rows=sorted(groups[k],key=lambda r:(r['observed_external_ends'],tuple(r['formula_error_signed_predicted_minus_stored'].values())))
        for r in rows:idx+=1;cases.append(dict(anonymous_case='U%02d'%idx,anonymous_observed_geometry_group='G%02d'%j,physical_occurrences_of_group=len(rows),**r))
    if (len(cases),len(groups))!=(25,13):raise ValueError('holdout cardinality changed')
    (out/'S10-RESIDUAL-PROFILES-031.json').write_text(json.dumps({'scope':'Anonymous physical case profiles on independently read SC MP0; identifiers cannot address the media. Comparisons are empirical and restricted to the tested hypotheses. No coordinates, bearings, source row IDs or file offsets.','physical_cases':25,'distinct_geometries':13,'profiles':cases,'source_for_decisive_next_test':'Independent historic source shape and pre-quantization length provenance, or publisher ordinary S10 metric specification. Do not fit vertices or words.'},indent=2,sort_keys=True)+'\n')
if __name__=='__main__':
    import sys
    profiles(*(Path(x) for x in sys.argv[1:]))
