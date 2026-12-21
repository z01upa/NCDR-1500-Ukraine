"""Replay five exact qualified source profiles as they arrive. Private output only; freshness required."""
import argparse,concurrent.futures,hashlib,json,os,resource,subprocess,sys,time
from pathlib import Path
from domains029 import js,pin
def run(base,geo,work,bnd,profile,layout,python):
    tag=f'{profile}-{layout}';field=work/'fields'/(tag+'.NON_DRIVABLE');out=work/(tag+'.NON_DRIVABLE')
    geom=geo/(profile+'-a.sqlite');here=Path(__file__).resolve().parent;records=[]
    def step(name,args):
        start=time.perf_counter();log=work/(tag+'.'+name+'.json');err=work/(tag+'.'+name+'.stderr');stat=work/(tag+'.'+name+'.bench')
        with log.open('w') as f,err.open('w') as e:
            child=subprocess.Popen([python,'-B',*map(str,args)],stdout=f,stderr=e,env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'});_,status,usage=os.wait4(child.pid,0);child.returncode=os.waitstatus_to_exitcode(status);stat.write_text(f'{time.perf_counter()-start:.3f} {usage.ru_maxrss}\n')
            if child.returncode:raise RuntimeError(f'{name}: exit {child.returncode}: {err.read_text()[-500:]}')
        records.append({'stage':name,'elapsed_seconds':round(time.perf_counter()-start,3),'peak_rss_kib':int(stat.read_text().split()[1]),'log_sha256':pin(log)})
        return json.loads(log.read_bytes())
    fields=step('field',[base/'research/omega-native-open-blocker-001/omega_absolute_027/mp0/scale_fields_027.py','build',base,geom,field,'--layout',layout])
    built=step('build',[here/'domains029.py',base,geom,field,bnd,out,profile,layout])
    checked=step('verify',[here/'read_domains029.py',base,out,built['manifest'],field])
    typ=step('typ',[here/'literal_typ029.py','build',base,out,built['manifest'],work/'typ'/(tag+'.NON_DRIVABLE.zip1')])
    with (work/(tag+'.receipt.json')).open('x') as f:json.dump({'run':records,'built':built,'verified':checked,'companion':typ,'disk_bytes_search':sum(p.stat().st_size for p in out.iterdir()),'field_counts':fields['counts']},f)
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for n in ('base','geo','work','borders'):p.add_argument(n,type=Path)
    p.add_argument('--workers',type=int,default=2);p.add_argument('--wait',type=int,default=1200);p.add_argument('--python',default='/usr/bin/python3');a=p.parse_args()
    for d in ('fields','typ'):(a.work/d).mkdir(parents=True,exist_ok=True)
    errors=[];candidates=[(n,l) for n in ('pisochyn','kharkiv','dnipro','kryvyi-rih','multiregion-windows') for l in 'ab'];pending={};end=time.monotonic()+a.wait
    with concurrent.futures.ThreadPoolExecutor(a.workers) as exe:
        while candidates or pending:
            for f in list(pending):
                if f.done():
                    n,l=pending.pop(f)
                    try:f.result();print(n,l,'ok',flush=True)
                    except Exception as e:errors.append((n,l,str(e)));print(n,l,repr(e),file=sys.stderr,flush=True)
            for n,l in candidates.copy():
                if len(pending)>=a.workers:break
                if (a.geo/(n+'-a.sqlite')).is_file():
                    candidates.remove((n,l));pending[exe.submit(run,a.base.resolve(),a.geo.resolve(),a.work.resolve(),a.borders.resolve(),n,l,a.python)]=(n,l)
            if candidates and time.monotonic()>end:raise RuntimeError(f'missing geometries: {candidates}')
            if candidates or pending:time.sleep(1)

    if errors:raise SystemExit(f'not all editions were completed: {errors}')
