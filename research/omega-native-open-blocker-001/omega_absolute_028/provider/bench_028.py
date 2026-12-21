"""Measure warm random member/page reads on one pinned generation, after separately timing snapshot admission."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import resource
from statistics import median
from time import perf_counter_ns
from container_reader_028 import need
from resource_provider_028 import baseline,Provider
def run(base,root,receipt):
    rng=random.Random(28002);t=perf_counter_ns();q=json.loads(receipt.read_bytes())
    with baseline(base).Bundle(base,root,q['edition_pin']) as b:
        v=Provider(b)
        mp=v.open_mp0('MP0',expected_sha256=q['mp0_sha256'],rd_count=2976)
        fea=v.open_fea('FEA',expected_sha256=q['fea_sha256'])
        zl=v.open_zip1('RL',expected_sha256=q['roles']['RL']['physical_sha256'])
        admit=(perf_counter_ns()-t)/1e6
        tests={};occup=[(l,j) for l,rows in enumerate(fea.layers) for j,r in enumerate(rows) if r[-1]]
        for role in ('MP0-page','FEA-cell','RL-logical-47-byte-window'):
            h=hashlib.sha256();lat=[];total=0
            for i in range(128):
                if role=='MP0-page':
                    k=rng.randrange(len(mp.rows));t=perf_counter_ns();r=mp.page(k)
                elif role=='FEA-cell':
                    l,j=rng.choice(occup);t=perf_counter_ns();r=fea.cell(l,j)
                else:
                    start=rng.randrange(zl.size-46);t=perf_counter_ns();zl.seek(start);r=zl.read(47)
                lat.append((perf_counter_ns()-t)/1000);total+=len(r);h.update(r)
            tests[role]={'operations':len(lat),'logical_bytes':total,'median_microseconds':round(median(lat),3),'p95_microseconds':round(sorted(lat)[121],3),'readback_sha256':h.hexdigest()}
        zl.close()
    return {'layout':q['layout'],'edition_pin':q['edition_pin'],'snapshot_and_admission_ms':round(admit,3),'sampled_reads':tests,'linux_peak_process_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'storage_bytes':sum(p.stat().st_size for p in root.iterdir()),'random_seed':28002,'note':'Cold provider verifies SHA and takes private disk snapshots. Samples exclude admission; MP0 page reads include validation, FEA samples occupied cells; estimates are not device timings.'}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('base',type=Path);p.add_argument('root',type=Path);p.add_argument('receipt',type=Path);a=p.parse_args()
    print(json.dumps(run(**vars(a)),indent=2,sort_keys=True))
