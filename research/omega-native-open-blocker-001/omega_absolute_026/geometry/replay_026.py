"""Two independent CLI processes per pinned O25 region; compare all output bytes."""
import argparse,atexit,json,os,resource,runpy,subprocess,sys,time
from pathlib import Path
from native_fields_026 import NAMES,dump,need
HERE=Path(__file__).resolve().parent
def replay(profiles,out):
    ans={}
    for profile in ("kharkiv","pisochyn","dnipro","kryvyi-rih","multiregion-windows"):
        src=profiles/(profile+"-1.sqlite"); comp=[]
        for v in ("A","B"):
            dest=out/(profile+"-"+v+".NON_DRIVABLE")
            env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1","PYTHONHASHSEED":{"A":"21","B":"169"}[v]}
            # RUSAGE_SELF belongs to this fresh process, not earlier siblings.
            start=time.monotonic()
            run=subprocess.run([sys.executable,"-B",__file__,"--worker","build",str(src),str(dest)],capture_output=True,env=env,check=False)
            need(run.returncode==0,run.stderr.decode())
            rss=int(run.stderr.decode().split("RSS_KiB=")[-1].strip())
            comp.append((dest,json.loads(run.stdout),dict(seconds=round(time.monotonic()-start,3),peak_rss_kib_linux=rss)))
        d1,r1,t1=comp[0];d2,r2,t2=comp[1]
        need(r1==r2 and all((d1/k).read_bytes()==(d2/k).read_bytes() for k in (*NAMES,"BUILD.json")),"different independent builds")
        ans[profile]={**r1,"clean_processes":2,"whole_files_byte_equal":4,"performance":[t1,t2]}
    return ans
if __name__=="__main__":
    if sys.argv[1:2]==["--worker"]:
        sys.argv=[str(HERE/"native_fields_026.py"),*sys.argv[2:]]
        atexit.register(lambda:print("RSS_KiB="+str(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss),file=sys.stderr))
        runpy.run_path(sys.argv[0],run_name="__main__");sys.exit(0)
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("profiles",type=Path);a.add_argument("fresh_output",type=Path)
    args=a.parse_args();args.fresh_output.mkdir()
    print(dump(replay(args.profiles,args.fresh_output)).decode(),end="")
