"""Independent pairs for distinct geographic profiles in an existing NEW campaign workspace.
Do not overlap *the same profile*. Completed stores are never overwritten.
"""
import argparse,concurrent.futures,json,os,shutil,sys
from pathlib import Path
import bench_regions as br
import master_cli as m

def one(idx,ip,work,prof):
    if shutil.disk_usage(work).free<2**31:raise OSError('need 2 GiB working reserve for profile pair')
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        results=list(pool.map(lambda side:br.worker(idx,ip,work,prof,side),('A','B')))
    a,b=results
    A,B=[work/(prof+'-'+x+'.FACTORY.NON_DRIVABLE') for x in ('A','B')]
    d=m.diff(A,B)
    if not d['identical_generations'] or d['different_products']:raise ValueError('clean twin mismatch')
    v=m.check(B,deep=True)
    geom=m.lane('geometry','neutral_geometry_025').verify(A/'objects'/a[0]['objects']['geometry.sqlite']['sha256'])
    data={'generation':a[0]['generation'],'builds':[a[1],b[1]],'twin':d,'deep_verification':v,'geometry_counts':geom['counts'],'bbox_e7':json.loads(geom['bbox_e7']),'outputs':a[0]['objects']}
    (work/(prof+'.profile.json')).write_bytes(m.encoded(data));return data
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('index',type=Path);p.add_argument('source_completeness');p.add_argument('existing_work',type=Path);p.add_argument('--profiles',required=True,nargs='+',choices=br.PROFILES);p.add_argument('--parallel',type=int,default=1,choices=(1,2));a=p.parse_args()
    br.audit_target(a.index,a.source_completeness);pin=m.file_sha(a.index)
    with concurrent.futures.ThreadPoolExecutor(a.parallel) as pool:
        rows=list(pool.map(lambda prof:one(a.index,pin,a.existing_work,prof),a.profiles))
    print(json.dumps(dict(zip(a.profiles,rows)),sort_keys=True))
