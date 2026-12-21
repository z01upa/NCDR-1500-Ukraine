"""Measure a fresh build+independent readback; never include timings in generation identity."""
import argparse, json, resource, time
from pathlib import Path
from scale_fields_027 import build,sha
if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('base');p.add_argument('geometry');p.add_argument('directory',type=Path);p.add_argument('--layout',choices=('a','b'),required=True);k=p.parse_args();t=time.monotonic();m=build(k.base,k.geometry,k.directory,k.layout)
 print(json.dumps({'profile':m['profile'],'layout':m['layout'],'seconds':round(time.monotonic()-t,3),'peak_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'disk_bytes':sum(x.stat().st_size for x in k.directory.iterdir()),'build_sha256':sha(k.directory/'BUILD.json'),'manifest':m},sort_keys=True))
