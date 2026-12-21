"""Measure two clean builds per profile, then compare serialized bytes; safe receipt, no source objects."""
import argparse,hashlib,json,pathlib,resource,subprocess,sys,time,shutil
import neutral_geometry_025 as geo
from pathlib import Path
def sha(p):
    with open(p,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def one(index,output,profile,layout):
    start=time.monotonic()
    r=geo.build(index,output,profile=profile,layout=layout)
    return {'seconds':round(time.monotonic()-start,3),'process_peak_rss_kib_linux':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'sqlite_bytes':Path(output).stat().st_size,'sqlite_sha256':sha(output),'verify':r}
def bench(index,dest,profiles,keep_twins=False):
    dest=Path(dest);dest.mkdir(exist_ok=True)
    rows={}
    for profile in profiles:
        vals=[]
        for gen in ('1','2'):
            path=dest/(profile+'-'+gen+'.sqlite')
            vals.append(json.loads(subprocess.check_output([sys.executable,__file__,'--one',str(index),str(path),profile])))
        if vals[0]['sqlite_sha256']!=vals[1]['sqlite_sha256'] or vals[0]['verify']!=vals[1]['verify']:raise ValueError('nondeterministic '+profile)
        rows[profile]={'exact_twins':True,'runs':vals}
        # Owned inactive duplicate only. Never unlink the first generation.
        if not keep_twins:(dest/(profile+'-2.sqlite')).unlink()
        (dest/'BENCHMARK.json').write_text(geo.js(rows)+'\n')
    return rows
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--one',action='store_true');p.add_argument('--layout',default='xy');p.add_argument('index');p.add_argument('output');p.add_argument('profiles',nargs='+');a=p.parse_args()
    print(geo.js(one(a.index,a.output,a.profiles[0],a.layout) if a.one else bench(a.index,a.output,a.profiles)))
