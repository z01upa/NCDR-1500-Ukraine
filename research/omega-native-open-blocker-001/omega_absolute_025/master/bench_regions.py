"""Compile and independently compare two fresh generations on each given real regional profile.
No national SQLite; pass the private sealed union index from geometry/national_windows.py.
Fresh 2x processes per profile; input pins, output hashes, CPU/RSS and disk receipts only.
"""
import argparse,concurrent.futures,hashlib,json,os,resource,subprocess,sys,time
from pathlib import Path
import master_cli as m
PROFILES=('dnipro','kryvyi-rih','pisochyn','kharkiv','multiregion-windows')
def audit_target(inp,country_receipt):
    r=m.get_receipt(inp);d=json.loads(Path(country_receipt).read_bytes())
    if r!=d['index'] or d['national_sha256']!='e08b4a8f88711aea8d8c9fa89b4eb161708c79a9290e30a6aee5cf748853a881' or d['national_bytes']!=888141800:raise ValueError('not the pinned national windows audit')
    return r,d
def inventory_size(path):
    return sum(p.stat().st_size for p in path.rglob('*') if p.is_file())
def worker(idx,ip,work,profile,side):
    s=work/(profile+'-'+side+'.FACTORY.NON_DRIVABLE');start=time.perf_counter();rp=work/(profile+'-'+side+'.json')
    if s.exists():raise ValueError('expect a new store')
    # Independent processes prevent accidental Python state sharing. Linux wait4 returns real per-child counters.
    with rp.open('wb') as out:
        p=subprocess.Popen([sys.executable,'-B',str(m.HOME/'master_cli.py'),'compile','--index',str(idx),'--index-pin',ip,'--profile',profile,'--store',str(s)],stdout=out,stderr=subprocess.DEVNULL)
        _,status,ru=os.wait4(p.pid,0);p.returncode=os.waitstatus_to_exitcode(status)
    if p.returncode:raise ValueError(f'{profile}/{side}: compile refused exit {p.returncode}')
    return json.loads(rp.read_bytes()),dict(wall_seconds=round(time.perf_counter()-start,4),user_cpu_seconds=round(ru.ru_utime,4),sys_cpu_seconds=round(ru.ru_stime,4),peak_rss_kib=ru.ru_maxrss,store_file_bytes=inventory_size(s))
def run(idx,country,root,profiles=PROFILES):
    idx=Path(idx);sr,c=audit_target(idx,country);work=Path(root);work.mkdir(exist_ok=False);pin=m.file_sha(idx);rows={}
    def result():
        return {'schema':'omega025/real-regional-twins-1','national_sha256':c['national_sha256'],'snapshot_utc':c['snapshot_utc'],'national_bytes':c['national_bytes'],'window_source_sha256':sr['source_sha256'],'window_index_sha256':pin,'window_population':sr['counts'],'window_bytes':sr['size_bytes'],'window_missing_refs':sr['missing_refs'],'source_origin':'© OpenStreetMap contributors, Open Database License 1.0; Geofabrik','qualification':'Separate civil windows in a partial PBF, not exhaustive administrative units/intercity corridors; held semantics; no real Siemens resources, routes, S8 or permission','profiles':rows,'status':m.STATUS}
    for prof in profiles:
        with concurrent.futures.ThreadPoolExecutor(2) as ex:
            vals=list(ex.map(lambda x:worker(idx,pin,work,prof,x),['A','B']))
        a,b=vals;diff=m.diff(work/(prof+'-A.FACTORY.NON_DRIVABLE'),work/(prof+'-B.FACTORY.NON_DRIVABLE'))
        if not diff['identical_generations'] or diff['different_products']:raise ValueError('independent twins differ')
        v=m.check(work/(prof+'-B.FACTORY.NON_DRIVABLE'),deep=True)
        geom=m.lane('geometry','neutral_geometry_025').verify(work/(prof+'-A.FACTORY.NON_DRIVABLE')/'objects'/a[0]['objects']['geometry.sqlite']['sha256'])
        rows[prof]={'generation':a[0]['generation'],'builds':[a[1],b[1]],'twin':diff,'deep_verification':v,'geometry_counts':geom['counts'],'bbox_e7':json.loads(geom['bbox_e7']),'outputs':a[0]['objects']}
        (work/'checkpoint.json').write_bytes(m.encoded(result()))
    return result()
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('index');p.add_argument('source_completeness');p.add_argument('new_workdir');p.add_argument('--profiles',nargs='+',choices=PROFILES,default=list(PROFILES));a=p.parse_args()
    print(json.dumps(run(a.index,a.source_completeness,a.new_workdir,a.profiles),sort_keys=True,indent=2))
