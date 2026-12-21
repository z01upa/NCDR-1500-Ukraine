"""Measure the actual child executable; compare fresh physical layouts by decoded source ledger."""
import argparse, json, os, subprocess, sys, time
from pathlib import Path
def run(base,geo,owner,out):
    t=time.monotonic()
    with out.with_suffix('.run.json').open('x') as f, out.with_suffix('.stderr').open('x') as e:
        p=subprocess.Popen([sys.executable,'-B',str(Path(__file__).with_name('seam_fields_028.py')),'build',str(base),str(geo),str(owner),str(out)],stdout=f,stderr=e)
        _,st,ru=os.wait4(p.pid,0);p.returncode=os.waitstatus_to_exitcode(st)
    if p.returncode:raise ValueError(out.with_suffix('.stderr').read_text())
    return dict(json.loads(out.with_suffix('.run.json').read_text()),seconds=round(time.monotonic()-t,3),cpu_user_s=round(ru.ru_utime,3),rss_kib_linux=ru.ru_maxrss,bytes=out.stat().st_size)
if __name__=='__main__':
    ap=argparse.ArgumentParser();[ap.add_argument(k,type=Path) for k in ('base','geo','owner','out')];a=ap.parse_args();print(json.dumps(run(a.base,a.geo,a.owner,a.out),sort_keys=True))
