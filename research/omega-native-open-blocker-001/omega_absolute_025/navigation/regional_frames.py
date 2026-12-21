"""Export only aggregate receipts by default. Private PNGs may optionally be retained by the caller."""
from __future__ import annotations
import argparse, json, resource, tempfile, time
from pathlib import Path
from diagnostic import render
from source_policy import audit
def run(geometries,output=None):
    result=[]
    with tempfile.TemporaryDirectory() as own:
        where=Path(own if output is None else output)
        for i,g in enumerate(geometries):
            start=time.monotonic();f=render(g,where/f'profile-{i:02d}.LAB-NON_DRIVABLE.png',width=960,height=640,labels=True)
            span=time.monotonic();r=audit(g)
            if r['geometry_sha256']!=f['geometry_sha256'] or r['source_sha256']!=f['source_sha256']:raise ValueError('mixed source or geometry')
            result.append({'profile':r['profile'],'frame':f,'restriction_scan':r,'seconds_render':round(span-start,3),'seconds_audit':round(time.monotonic()-span,3),'process_peak_rss_kib_linux':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss})
    return dict(schema='omega025/region-frames-rules/1',country_route_generated=False,rows=result)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('geometries',nargs='+');p.add_argument('--frames-dir');a=p.parse_args()
    print(json.dumps(run(a.geometries,a.frames_dir),sort_keys=True))
