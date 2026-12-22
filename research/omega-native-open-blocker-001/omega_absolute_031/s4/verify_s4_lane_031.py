"""Independently reconcile published aggregate heads and held parcels with original MF001 counts."""
from pathlib import Path
import json,argparse
def load(p):return json.loads(p.read_bytes())
def verify(base,out):
    s=load(out/'S4-CORPUS-031.json'); hold=load(out/'S4-HOLDOUT-031.json');ords=load(out/'S4-ORDER-EXPERIMENTS-031.json');counter=load(out/'S4-COUNTEREXAMPLES-031.json');oracle=load(out/'S4-INDEPENDENT-READBACK-031.json')
    records={};mf=base/'research/omega-native-open-blocker-001/map_factory_001'
    for name,ed in s['editions'].items():
        deg=ed['heads_by_degree'];heads=sum(deg.values());inc=sum(int(k)*v for k,v in deg.items())
        assert inc==ed['local_endpoint_incidences']
        tests=ords['by_edition'][name];neg=counter['physical_counts'][name]
        for d,rows in tests.items():
            for test,(n,m) in rows['all'].items():
                assert 0<=m<=n<=deg[d] and neg[d].get(test,0)==n-m
        if name=='EUZ':
            assert [deg[str(i)] for i in range(1,8)]==[110228,527552,281489,32892,1712,222,21]
            assert sum(neg[str(i)].get('ascending_slot',0) for i in range(2,8))==537311
        else:
            original=load(mf/('original_cd_'+name[-4:]+'.json'));ref=original['counts']
            assert ed['iso_sha256']==original['original_iso_sha256'] and ed['sha256']==original['mp0_sha256']
            assert ed['s5_in_qualified_parcels']+ed['withheld_edges']==ref['S5_rows']
            assert heads+sum(v for d,v in deg.items() if int(d)>4)+ed['withheld_slots']==ref['S0_records']
            for d,v in hold['controls'][name].items():
                assert v['independent_heads']+v['overlap_excluded']==deg[d]
        assert name in oracle['editions'] and oracle['editions'][name]['match']
        records[name]=dict(qualified_heads=heads,qualified_active_arms=inc,withheld_parcels=ed['withheld_parcels'],s4_slots_reconciled=True,independent_sample_heads=oracle['editions'][name]['heads'])
    assert len(records)==9 and not s['not_scanned'] and not load(out/'S4-RESIDUAL-BLOCKERS-031.json')['native_acceptance']
    return dict(scope='Arithmetic reconciliation only, not an OEM gate; independent angular reader totals recorded separately',editions=records)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('base',type=Path);p.add_argument('out',type=Path);a=p.parse_args(); print(json.dumps(verify(a.base,a.out),indent=2,sort_keys=True))
