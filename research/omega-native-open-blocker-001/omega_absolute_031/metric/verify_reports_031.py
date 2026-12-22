"""Independent arithmetic and refusal audit of safe reports; no proprietary inputs."""
import argparse,json,hashlib
from pathlib import Path
def verify(report,base):
    def rd(src):return json.loads(src.read_text())
    out=rd(report/'S10-LONG-EDGE-CORPUS-031.json');cells=rd(report/'S10-FACTORIAL-EXPERIMENT-031.json')
    q=out['primary_totals'];assert sum(v['Q13']['n'] for k,v in q.items() if k in ('long','below_threshold'))==q['all']['Q13']['n']
    for ed in out['ordinary_member_sha256']:
        summa=out['directly_read_by_edition'][ed]; z=summa['straight']['chord']
        assert z['n']==z['exact'] and z['abs']==0, ('known straight model failure',ed)
    full=out['pinned_eight_disc_direct_totals_excluding_EUZ']
    mf=base/'research/omega-native-open-blocker-001/map_factory_001';agg=rd(mf/'aggregate.json')
    data=agg['comparisons'];mod=agg['hypothesis']
    if len([k for k in out['ordinary_member_sha256'] if k.startswith('CD_')])==8:
        for a,b in [('all','all'),('curved','curved'),('straight','straight'),('external','external_endpoint')]:
            a=full[a]['chord'];b=data[b][mod];assert (a['n'],a['exact'],a['abs'],a['signed'])==(b['n'],b['exact'],b['absolute_sum'],-b['signed_sum']), (a,b)
    if len(out['primary_editions'])==2:
        assert q['all']['Q13']['n']==11007069
        assert q['long']['Q13']['n']==1206
        assert q['long']['Q13']['GE100']==q['all']['Q13']['GE100']==402
        assert q['below_threshold']['Q13']['n']-q['below_threshold']['Q13']['exact']==528180
        assert q['long_external']['Q13']['abs']>=q['long']['Q13']['abs']+q['external']['Q13']['abs']-q['all']['Q13']['abs']
        r=rd(report/'S10-RESIDUAL-25-031.json');h=rd(report/'S10-HOLDOUT-031.json')
        assert (h['holdout_physical_rows'],r['physical_rows'])==(117,25)
    print('OK: checked direct strata, baseline contracts, scopes; a scientific result is not an OEM acceptance.')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('report',type=Path);p.add_argument('base',type=Path);a=p.parse_args();verify(a.report,a.base)
