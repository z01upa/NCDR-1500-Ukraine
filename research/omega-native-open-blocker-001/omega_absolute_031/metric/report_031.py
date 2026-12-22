"""Build publication-safe reports from local original-member counts and private held-out rows. No coordinates/byte payloads exported."""
from collections import Counter,defaultdict
from itertools import product
from math import floor
import argparse,hashlib,json,statistics
from pathlib import Path
from metric_control_031 import raw,shortest,exact_chord,quant_bound
def dump(p,x):p.write_text(json.dumps(x,sort_keys=True,indent=2)+'\n')
def read(p):return json.loads(p.read_text())
def run(base,private,out):
    fac=base/'research/omega-native-open-blocker-001/map_factory_001'
    pins={p.stem:p.read_text().strip() for p in sorted(private.glob('*.pin'))}
    primary=[k for k in ('CD_7184','CD_7186') if k in pins]
    rows=[]; cases={}; allrows={}; tables={}
    for ed in pins:
        xx=[]
        for line in (private/(ed+'.counts')).read_text().splitlines():
            L,E,V,*q=line.split();o,n=map(lambda r:dict(zip(('n','exact','abs','signed','GE100'),map(int,r))),[q[:5],q[5:]])
            xx.append(dict(edition=ed,length_bin=L,external=int(E),interior_vertices_bin=V,Q13=o,chord=n))
        rows.extend(xx);tables[ed]=xx
        samples=[]
        for line in (private/(ed+'.private')).open():
            p,e,L,ext,ni,old,new,eligible,*coords=line.split();g=tuple(tuple(map(int,x.split(','))) for x in coords)
            L,ni,old,new,eligible=map(int,(L,ni,old,new,eligible));assert len(g)==ni+2 and raw(g)==new
            samples.append((int(p),int(e),L,int(ext),ni,old,new,eligible,g))
        allrows[ed]=samples;cases[ed]=[r for r in samples if r[7]]
    def sumrows(seq,model):return {k:sum(x[model][k] for x in seq) for k in ('n','exact','abs','signed','GE100')}
    def lg(r):return int(r['length_bin'].split('-')[0].split('+')[0])>=65536
    subsets={'all':lambda r:True,'long':lg,'external':lambda r:r['external']>0,'long_external':lambda r:lg(r) and r['external']>0,'below_threshold':lambda r:not lg(r),'straight':lambda r:r['interior_vertices_bin']=='0','curved':lambda r:r['interior_vertices_bin']!='0','curved_external':lambda r:r['interior_vertices_bin']!='0' and r['external']>0}
    def report(seq):return {k:{m:sumrows([r for r in seq if f(r)],m) for m in ('Q13','chord')} for k,f in subsets.items()}
    tw=list(r for r in rows if r['edition'] in primary);roll=report(tw);allcd=report([r for r in rows if r['edition'].startswith('CD_')]);byed={k:report(tables[k]) for k in pins}
    def share(x,y):return round(100*x/y,8) if y else None
    jointshare=share(roll['long_external']['Q13']['abs'],roll['all']['Q13']['abs'])
    # Each cell keeps true signed and absolute sums; compare comparable length AND shape bins only.
    matched=[]
    for ed in primary:
        for L,V in sorted({(r['length_bin'],r['interior_vertices_bin']) for r in tables[ed]},key=str):
            q=[r for r in tables[ed] if r['length_bin']==L and r['interior_vertices_bin']==V]
            local=sumrows([r for r in q if not r['external']],'Q13');ext=sumrows([r for r in q if r['external']],'Q13')
            if local['n'] and ext['n']:
                matched.append(dict(edition=ed,length_bin=L,interiors=V,local_n=local['n'],external_n=ext['n'],local_MAE=local['abs']/local['n'],external_MAE=ext['abs']/ext['n']))
    facsum=dict(rows=rows,paired_length_and_complexity_cells=matched,matched_cells=len(matched),external_MAE_higher=sum(r['external_MAE']>r['local_MAE'] for r in matched),
       external_MAE_equal=sum(r['external_MAE']==r['local_MAE'] for r in matched),scope='Matched bins only, not conditioning on continuous geometry or unique roads; no causal contract.',ordinary_member_sha256=pins)
    dump(out/'S10-FACTORIAL-EXPERIMENT-031.json',facsum)
    agg=read(fac/'aggregate.json'); model=agg['hypothesis']; ae=agg['comparisons']; pub=read(fac/'units_aggregate.json')
    ex=read(fac/'metric_exception_audit.json');prior=read(fac/'metric_lift_survey.json')
    for ed in primary:
        old=ex['BNL' if ed=='CD_7184' else 'SC']['groups']
        for key,key2 in [('all','raw'),('long','large_stored_ge_65536'),('external','external_endpoint')]:
            m=byed[ed][key]['Q13'];g=old[key2];assert m['n']==g['n'] and m['exact']==g['exact'] and m['abs']==round(g['MAE']*g['n'])
    comp=dict(geometry_corpus='exact MP0 member SHA; EUZ independent member not included in eight original-CD totals',primary_editions=primary,ordinary_member_sha256=pins,
        directly_read_by_edition=byed,primary_totals=roll,pinned_eight_disc_direct_totals_excluding_EUZ=allcd,
        current_original_share_long_external=jointshare,current_original_share_long=share(roll['long']['Q13']['abs'],roll['all']['Q13']['abs']),
        below_threshold_mismatch_Q13=roll['below_threshold']['Q13']['n']-roll['below_threshold']['Q13']['exact'],
        below_threshold_mismatch_confirmed_straight_formula_applied_chordwise=roll['below_threshold']['chord']['n']-roll['below_threshold']['chord']['exact'],
        all8_published_evidence_not_new_rerun={'physical':agg['physical_records'],'straight':pub['all_straight_controls'],'external_share_corrected_chord_percent':share(ae['external_endpoint'][model]['absolute_sum'],ae['curved'][model]['absolute_sum'])},
        long_record_reporting='Stored length threshold is a cohort boundary, NOT an OEM format bit. Individual coordinate/ordinary member copies kept private; aggregate strata exported.',native=False)
    longclusters=defaultdict(list)
    for ed in primary:
        for p,e,L,ext,ni,old,new,eligible,g in allrows[ed]:
            if L>=65536:longclusters[min(g,g[::-1])].append((ed,L,old-L,new-L))
    comp['historical_aggregate_file_sha256']={n:hashlib.sha256((fac/n).read_bytes()).hexdigest() for n in ('aggregate.json','units_aggregate.json','metric_exception_audit.json','metric_lift_survey.json')}
    comp['geometry_copy_controls']={'unique_long_geometries':len(longclusters),'multiple_physical_row_shapes':sum(len(x)>1 for x in longclusters.values()),'cross_edition_shapes':sum(len({a[0] for a in x})>1 for x in longclusters.values()),'same_complete_shape_multiple_stored_lengths':sum(len({a[1] for a in x})>1 for x in longclusters.values()),'same_path_ignores_orientation':True,'meaning':'Exact observed coordinates, not a claim of independent road identity.'}
    dump(out/'S10-LONG-EDGE-CORPUS-031.json',comp)
    seen={min(x[-1],x[-1][::-1]) for x in cases.get('CD_7184',[])};sc='CD_7186';scope='Scandinavia exact eligible canonical shapes not in eligible BeNeLux'
    sample=[r for r in cases.get(sc,[]) if min(r[-1],r[-1][::-1]) not in seen];counts=Counter();res=[];buckets={}
    for p,e,L,ext,ni,old,new,eligible,g in sample:
        alternative=shortest(g);alt=raw(alternative);counts['n']+=1;counts['raw_exact']+=new==L;counts['shortest_exact']+=alt==L
        if new==L or alt==L:continue
        key=min(g,g[::-1]);buckets.setdefault(key,set()).add(L)
        candidates=(g,alternative)
        qr=min(abs(raw(v)-L)-quant_bound(v) for v in candidates)
        total=min(abs(floor(sum(exact_chord(a,b) for a,b in zip(v,v[1:]))+.5)-L) for v in candidates)
        frac=min(abs(sum(floor(exact_chord(a,b,False)+.5) for a,b in zip(v,v[1:]))-L) for v in candidates)
        res.append(dict(parcel=p,slot=e,interiors=ni,external_count=ext,raw_error=new-L,shortest_error=alt-L,
            minimum_excess_beyond_half_tick_bound_in_both_paths=qr,round_once_best_abs_error=total,fractional_latitude_midpoint_best_abs_error=frac))
    hold={'scope':scope,'both_original_editions_read':sc in pins and 'CD_7184' in pins,'new_original_experiment':dict(counts),
          'published_reference_not_substituted_for_original':prior['SC']['groups']['not_seen_in_BNL'],
          'holdout_physical_rows':len(sample),'holdout_distinct_canonical_geometries':len({min(r[-1],r[-1][::-1]) for r in sample}),'copied_physical_rows_not_claimed_independent':True,'training_shape_exclusion_size':len(seen),'native':False}
    dump(out/'S10-HOLDOUT-031.json',hold)
    if sc in pins and 'CD_7184' in pins:assert len(sample)==117 and len(res)==25
    dump(private/'residual-rowwise-031.private.json',res)
    dump(out/'S10-RESIDUAL-25-031.json',dict(scope=scope,read_sc_original=sc in pins,physical_rows=len(res),distinct_shapes=len(buckets),
        endpoints_external_count_histogram=dict(Counter(r['external_count'] for r in res)),interior_vertex_count_histogram=dict(Counter(r['interiors'] for r in res)),
        distinct_shapes_with_competing_stored_lengths=sum(len(v)>1 for v in buckets.values()),
        shortest_over=sum(r['shortest_error']>0 for r in res),shortest_under=sum(r['shortest_error']<0 for r in res),
        raw_over=sum(r['raw_error']>0 for r in res),raw_under=sum(r['raw_error']<0 for r in res),
        half_tick_rounding_ruled_out_for_both_measured_shapes=sum(r['minimum_excess_beyond_half_tick_bound_in_both_paths']>0 for r in res),
        exact_using_round_once_in_either_path=sum(r['round_once_best_abs_error']==0 for r in res),
        exact_using_fractional_midpoint_in_either_path=sum(r['fractional_latitude_midpoint_best_abs_error']==0 for r in res),
        caveat='Bound assumes same vertices, nearest half tick per original coordinate, same projected-axis formula and integer rounding; not evidence about unobserved intermediate vertices or historic source geometry. No adjusted geometry is written.'))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('base',type=Path);p.add_argument('private',type=Path);p.add_argument('out',type=Path);a=p.parse_args();run(a.base,a.private,a.out)
