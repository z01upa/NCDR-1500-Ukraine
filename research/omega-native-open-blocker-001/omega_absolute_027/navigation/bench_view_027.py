"""Warm file-cache physical-only viewport benchmark, single open streams, no neutral database."""
import argparse,hashlib,json,resource,statistics,time
from pathlib import Path
from view_027 import View,digest,require
def bench(view,wire,pin):
    require(digest(view)==pin,'wrong index');start=time.perf_counter()
    with Path(view).open('rb') as i,Path(wire).open('rb') as b:
        v=View(i,b);require(v.pin==digest(wire),'wrong physical generation')
        init=time.perf_counter()-start
        r=max(v.rows,key=lambda r:r[4]);x=v.ox+(r[0]%v.w)*512+256;y=v.oy+(r[0]//v.w)*512+256
        rs=[];durations=[];ids=hashlib.sha256()
        for ox in range(-512,513,256):
            for oy in range(-512,513,256):
                box=x+ox-256,y+oy-256,x+ox+256,y+oy+256
                t=time.perf_counter();hits,m=v.query(box);durations.append(time.perf_counter()-t)
                rs.append(m);ids.update((json.dumps(hits,separators=(',',':'))+'\n').encode())
    return dict(schema='o27/viewport-benchmark/1',mode='single process, sequential 5x5 viewports around densest occupied source cell; OS cache uncontrolled. Excludes open+full hash and output rendering.',index_pin=pin,cell_pin=v.pin,cells=len(v.rows),physical_bytes=Path(wire).stat().st_size,cameras=len(rs),seconds_min=min(durations),seconds_median=statistics.median(durations),seconds_max=max(durations),total_seconds=sum(durations),open_full_pins_seconds=init,peak_process_rss_kib_linux=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,checked_selected_sha256=ids.hexdigest(),stored_bytes_read=sum(r['stored_bytes_read'] for r in rs),cells_read=sum(r['cells_read'] for r in rs),total_hits=sum(r['hits'] for r in rs),coords_decoded=sum(r['decoded'] for r in rs),native_atlas=False)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('view');p.add_argument('wire');p.add_argument('pin');q=p.parse_args();print(json.dumps(bench(q.view,q.wire,q.pin),sort_keys=True,indent=2))
