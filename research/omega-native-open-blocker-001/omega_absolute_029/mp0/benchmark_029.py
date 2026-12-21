"""Build two layouts twice from pinned geometry; emit reproducible measurements."""
import argparse,concurrent.futures,datetime,hashlib,json,os,shutil,subprocess,sys,tempfile,time
from pathlib import Path
def one(base,src,out,profile):
    here=Path(__file__).resolve().parent;g=src/(profile+'-a.sqlite');marker=src/(profile+'-a.json');t=time.monotonic()
    while not (g.is_file() and marker.is_file() and marker.stat().st_size):
        if time.monotonic()-t>1800:raise RuntimeError('source not yet published: '+profile)
        time.sleep(2)
    results={}
    for ed in ('a','b'):
        builds=[]
        for rep in range(2):
            path=out/f'{profile}-{ed}.NON_DRIVABLE.sqlite'
            receipt=out/f'{profile}-{ed}.json'
            if rep:path=out/f'{profile}-{ed}-replica.NON_DRIVABLE.sqlite';receipt=out/f'{profile}-{ed}-replica.json'
            before=time.perf_counter()
            if receipt.exists() and receipt.stat().st_size == 0 and not path.exists():receipt.unlink()
            with receipt.open('x') as log:
                perf=out/(receipt.stem+'.usage')
                subprocess.run([sys.executable,'-B',str(here/'dated_mp0_029.py'),'build',str(base),str(g),ed,str(path)],stdout=log,check=True,env={**os.environ,'OMEGA029_CHILD_USAGE':str(perf)})
            row=json.loads(receipt.read_bytes());row['peak_rss_kib']=int(perf.read_text());row['seconds']=round(time.perf_counter()-before,3);row['bytes']=path.stat().st_size
            builds.append(row)
            if rep:
                if builds[0]['file_sha256']!=row['file_sha256']:raise RuntimeError('independently generated files differ')
                path.unlink()
        results[ed]=builds
    if results['a'][0]['logical_sha256']!=results['b'][0]['logical_sha256'] or results['a'][0]['physical_sha256']==results['b'][0]['physical_sha256']:raise RuntimeError('physical twins not qualified')
    (out/(profile+'-BENCH.json')).write_text(json.dumps(results,indent=2,sort_keys=True)+'\n')
    return profile,results
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('base',type=Path);p.add_argument('source',type=Path);p.add_argument('out',type=Path);p.add_argument('--workers',type=int,default=2);p.add_argument('--profiles',nargs='+',default=['pisochyn','kharkiv','dnipro','kryvyi-rih','multiregion-windows'])
    a=p.parse_args();result={}
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.workers) as pool:
        jobs=[pool.submit(one,a.base.resolve(),a.source.resolve(),a.out.resolve(),k) for k in a.profiles]
        for f in concurrent.futures.as_completed(jobs):
            profile,rows=f.result();result[profile]=rows
    print(json.dumps(result,sort_keys=True,indent=2))
