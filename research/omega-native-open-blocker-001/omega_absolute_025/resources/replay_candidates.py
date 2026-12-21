"""Run on private verified H26 and the exact legacy regional OSM index. Emits only aggregate comparisons."""
import argparse,hashlib,json,sys,time
from pathlib import Path
import address_index as a
import candidate_evidence as t
def run(repo,h26,current,cohort,work):
    start=time.monotonic(); work=Path(work); work.mkdir(exist_ok=False)
    old=Path(repo)/'research/omega-native-open-blocker-001/omega_absolute_023'
    sys.path.insert(0,str(old/'resources'));sys.path.insert(0,str(old/'resource_audits'))
    from compare_address_cohort_023 import compare
    receipt=compare(cohort,h26,current)
    if receipt!=json.loads((old/'resource_audits/H26-CURRENT-ADDRESS-COHORT-023.json').read_text()):raise ValueError('cohort replay differs from O23')
    pin='a60a488a1b9ca568bcbed72b86eb8b495fe2afbdad873db458cdb9dfdf2c7748'
    idx=work/'current-civic.sqlite';ct=a.build(current,idx,pin,profile='legacy-kharkiv-pisochyn-023')
    joined=t.build(repo,current,idx,work/'candidate-ledger.sqlite')
    if joined['candidate_rows']!=38 or joined['distinct_address_objects']!=18:raise ValueError('unexpected candidate count')
    with a.ro(work/'candidate-ledger.sqlite') as d:
        variants=dict(d.execute('SELECT n,count(*) FROM(SELECT kind,id,count(*) AS n FROM review GROUP BY kind,id) GROUP BY n ORDER BY n'))
        all_valid=True
        for k,i,n in d.execute('SELECT kind,id,count(*) FROM review GROUP BY kind,id'):
            hit=t.lookup(work/'candidate-ledger.sqlite',k,i)
            all_valid &= hit['review_chains']==n and hit['route_target'] is False
    if not all_valid:raise ValueError('private typed lookup failed')
    return {'schema':'omega025-current-cohort-integration/1','scope':'public aggregate ONLY','source_sha256':pin,'osm_utc':'2026-12-19T21:20:56Z','historical_claims':receipt,'source_index_sha256':ct['source_index_sha256'],'current_catalogue':ct,'candidate_join':joined,'count_of_objects_by_candidate_chain_count':variants,'independent_lookup_for_each_address':True,'civic_sqlite_sha256':hashlib.file_digest(idx.open('rb'),'sha256').hexdigest(),'bytes':idx.stat().st_size,'elapsed_seconds':round(time.monotonic()-start,3)}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('repo','h26','current','cohort','work'):p.add_argument(name)
    print(json.dumps(run(**vars(p.parse_args())),sort_keys=True,indent=2))
