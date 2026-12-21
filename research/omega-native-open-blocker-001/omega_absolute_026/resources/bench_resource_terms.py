"""Two clean runs per O25-pinned input with separate, held byte products."""
import argparse, json, os, resource, subprocess, sys, time
from pathlib import Path

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('input_dir',type=Path,help='directory of O25 country-profile .sqlite files')
    p.add_argument('h26',type=Path,help='O25 historical H26 neutral .sqlite')
    p.add_argument('output',type=Path,help='new private bench directory')
    a=p.parse_args();a.output.mkdir()
    cli=Path(__file__).with_name('resource_terms_026.py')
    rows={}
    for name,geo in [(n,a.input_dir/f'{n}-1.sqlite') for n in ('pisochyn','kharkiv','dnipro','kryvyi-rih','multiregion-windows')]+[('h26',a.h26)]:
        runs=[]
        for run in ('a','b'):
            out=a.output/(name+'-'+run)
            start=time.monotonic()
            child=subprocess.run([sys.executable,cli,'build',geo,out],capture_output=True,check=True)
            elapsed=time.monotonic()-start
            control=json.loads(subprocess.check_output([sys.executable,cli,'verify',geo,out]))
            runs.append({'elapsed_s':round(elapsed,3),'peak_children_kib_running_max_linux':resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
                         'receipt':json.loads(child.stdout),'exact_checks':control['verified_exact'],'prefix_checks':control['verified_prefixes']})
        if runs[0]['receipt']!=runs[1]['receipt']: raise ValueError('non-deterministic output: '+name)
        rows[name]=runs
    print(json.dumps({'results':rows,'all_twins_equal':True,'release':'BLOCKER 001 / NO_GO'},indent=2,ensure_ascii=False,sort_keys=True))
if __name__=='__main__': main()
