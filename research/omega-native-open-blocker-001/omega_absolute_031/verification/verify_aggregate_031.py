"""Independent arithmetic audit of the already-published civil GIS aggregate receipts."""
import argparse, hashlib, json
from decimal import Decimal
from pathlib import Path


def audit(base):
    d = base / 'research/omega-native-open-blocker-001/map_factory_001'
    files = ['aggregate.json', 'units_aggregate.json', 'metric_exception_audit.json', 'metric_lift_survey.json']
    pins = {f: hashlib.sha256((d/f).read_bytes()).hexdigest() for f in files}
    all_, units, e, lift = [json.loads((d/f).read_text(),parse_float=Decimal) for f in files]
    hyp = 'axes_us_survey_rounded_b_chord'
    raw = all_['comparisons']['all'][hyp]
    ext = all_['comparisons']['external_endpoint'][hyp]
    def group(k):
        rows=[e[ed]['groups'][k] for ed in ('BNL','SC')]
        n=sum(v['n'] for v in rows)
        abs_est=sum(v['MAE']*v['n'] for v in rows)
        # Each published mean is rounded to at most 10 decimals; the exact
        # integer sum must fall in this interval.
        rounding_uncertainty=Decimal(n)*Decimal('0.00000000005')
        exact=round(abs_est)
        if abs(abs_est-Decimal(exact))>rounding_uncertainty or rounding_uncertainty>=Decimal('0.5'):
            raise ValueError('not uniquely supported by rounded means')
        return n,exact
    n,ae=group('raw')
    big_n,big=group('large_stored_ge_65536')
    ext_n,ext2=group('external_endpoint')
    severe_n,severe=group('raw_abs_error_ge_100')
    share=lambda x,y: float(Decimal(x)*100/Decimal(y))
    assert n==11007069 and big_n==1206 and severe_n==402
    sc=lift['SC']['groups']['not_seen_in_BNL']
    # shortest envelope selects among candidates including raw; validate
    # equal raw exact + recovered minus lost, instead of assuming independence.
    s=sc['shortest_envelope']; r=sc['raw']
    union_exact=r['exact']+s['transitions']['recovered_exact']
    assert s['exact']==union_exact-s['transitions'].get('lost_exact',0)
    return {'input_sha256':pins,'classification':'independent arithmetic replay of historical aggregate receipts, not new ISO readback',
            'all_physical_records':raw['n'],'external_abs_error_share_percent':share(ext['absolute_sum'],raw['absolute_sum']),
            'straight_control_count':units['all_straight_controls'],
            'bnl_sc':{'physical_records':n,'raw_abs_error':ae,'long_records':big_n,'long_abs_error':big,'long_share_percent':share(big,ae),
                      'external_records':ext_n,'external_abs_error':ext2,'external_share_percent':share(ext2,ae),
                      'long_and_external_inclusion_exclusion_lower_bound_percent':share(max(0,big+ext2-ae),ae),
                      'severe_abs_ge_100_records':severe_n,'severe_abs_error':severe},
            'unseen_in_BNL_SC':{'records':s['n'],'raw_or_shortest_exact':union_exact,'neither_exact':s['n']-union_exact},
            'claims_scope':'Physical rows; overlap not removed except the explicit held-out geometry group. Bounds do not establish causation or an OEM generative model.',
            'native_accepted':False,'release':'BLOCKER 001 / NO_GO'}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('base',type=Path);a=p.parse_args()
    print(json.dumps(audit(a.base),indent=2,sort_keys=True))
