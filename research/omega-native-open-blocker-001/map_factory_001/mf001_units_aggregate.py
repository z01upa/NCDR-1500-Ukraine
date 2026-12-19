#!/usr/bin/env python3
"""Aggregate independent eight-disc straight S5 observations; choose no production rule."""
from argparse import ArgumentParser
import json, math
from pathlib import Path
EXPECTED={f"CD_{i}" for i in (7178,7182,7183,7184,7185,7186,7187,7188)}
A=6378137.0
B=A*(1-1/298.257223563)
US_FOOT=1200/3937

def aggregate(paths):
    D=sorted((json.loads(p.read_text()) for p in paths),key=lambda r:r['volume'])
    seen={d['volume'] for d in D}
    if len(D)!=len(EXPECTED) or seen!=EXPECTED: raise ValueError("need eight distinct approved regional original receipts")
    n=sum(d['domain']['records'] for d in D)
    exact={k:sum(d['exact'][k] for d in D) for k in sorted(D[0]['exact'])}
    bounds={}
    fields=['mean_int_both_axis','mean_int_east_only','mean_int_north_only','mean_real_both_axis','mean_int_relative_east_scale','mean_int_relative_north_scale','mean_int_common_scale_phi_gt_45','mean_int_common_scale_phi_le_45']
    for k in fields:
        lo=max(D,key=lambda d:d['fit_receipts'][k]['interval'][0]); hi=min(D,key=lambda d:d['fit_receipts'][k]['interval'][1])
        low=lo['fit_receipts'][k]; high=hi['fit_receipts'][k]
        a,b=low['interval'][0],high['interval'][1]
        bounds[k]={'interval':[a,b],'nonempty':a<b,'original_controls':sum(d['fit_receipts'][k]['controls'] for d in D),
                   'lower_reference':dict(low['limiting_witnesses'][0],edition=lo['volume']),
                   'upper_reference':dict(high['limiting_witnesses'][1],edition=hi['volume'])}
    rel=bounds['mean_int_relative_north_scale']['interval']
    B_bounds=[x*B for x in rel]
    CV=[]
    for test in D:
        ints=[d['fit_receipts']['mean_int_relative_north_scale']['interval'] for d in D if d is not test]
        a=max(x[0] for x in ints)*B;b=min(x[1] for x in ints)*B
        # Hypothesis is fixed: choose the unique one-decimal meter radius, if any.
        mn=math.ceil(a*10);mx=math.ceil(b*10)-1
        out={"held_out":test['volume'],"geometry_overlap_possible":True,"train_B_m_interval":[a,b],
             "held_out_controls":test['domain']['records']}
        if mn==mx==63_567_523:
            out.update(selected_B_m=mn/10,held_out_matches=test['exact']['b_decimal_6356752_3'])
        CV.append(out)
    dom={x:sum(d['domain'][x] for d in D) for x in ('equal_endpoints_straight','external_straights','odd_lat_middle','single_word','min_below_one_unit')}
    dom['observed_min_word']=min(d['domain']['minimum'] for d in D)
    dom['observed_max_word']=max(d['domain']['maximum'] for d in D)
    dom['observed_max_abs_dx']=max(d['domain']['max_deltas'][0] for d in D)
    dom['observed_max_abs_dy']=max(d['domain']['max_deltas'][1] for d in D)
    dom['within_exact_WGS84_minor_hypothesis_half_margin']={k:sum(d['domain']['phase_tight'][k] for d in D) for k in D[0]['domain']['phase_tight']}
    misses={d['volume']:d['failures_sample']['survey_exact'] for d in D if d['failures_sample']['survey_exact']}
    return {'all_straight_controls':n,'only_straight_geometry':True,'native_provider_or_writer_confirmed':False,
            'equatorial_axis_m':A,'exact_WGS84_minor_axis_m':B,'us_survey_unit_m':US_FOOT,
            'fit_conditional_B_m_inclusive_lower_exclusive_upper':B_bounds,
            'exact_by_variant':exact,'domain':dom,'analytic_bounds':bounds,'leave_one_edition_out':CV,
            'exact_semiminor_near_ties':misses,
            'primary_sources':{'WGS84':'https://earth-info.nga.mil/?action=wgs84&dir=wgs84',
                               'legacy_unit':'https://www.nist.gov/pml/us-surveyfoot'},
            'release':'NO_GO'}

if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    p.add_argument('receipts',type=Path,nargs='+')
    a=p.parse_args()
    print(json.dumps(aggregate(a.receipts),sort_keys=True,indent=2))

