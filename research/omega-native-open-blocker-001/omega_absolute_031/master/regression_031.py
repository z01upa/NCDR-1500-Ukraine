"""Repeat available repository regressions; never represent previous receipts as current runs."""
import argparse,hashlib,json,os,re,subprocess,sys,time
from pathlib import Path
ST='research/omega-native-open-blocker-001'
CASES=('025/provider/test_offline_provider','025/geometry/test_neutral_geometry_025','025/resources/test_resources_025','026/completion/geometry/test_closure_026','026/navigation/test_strokes','026/resources/test_resource_terms_026','027/provider/test_regional_session_027','027/source/test_residual_027','028/provider/test_provider_028','028/topology/test_e5_topology_028','029/nav/test_navigation_029')
def replay(repo,out,osmium,pydep,work):
    r=Path(repo).resolve();work=Path(work);work.mkdir(parents=True,exist_ok=True)
    notes=[]
    for seed in (17,97):
        for lane in CASES:
            f=r/ST/('omega_absolute_'+lane+'.py')
            env={**os.environ,'OMEGA_BASE':str(r),'OMEGA025_REPO':str(r),'OSMIUM':str(Path(osmium).resolve()),'PYTHONDONTWRITEBYTECODE':'1','PYTHONHASHSEED':str(seed),'PYTHONPATH':os.pathsep.join(map(str,(Path(pydep).resolve(),r/ST/'omega_absolute_023/road',r/ST/'omega_absolute_028/provider')))}
            cmd=[sys.executable,'-B','-m','unittest','-v',f.stem] if '029/' not in lane else [sys.executable,'-B',str(f),str(r)]
            t=time.monotonic();p=subprocess.run(cmd,cwd=f.parent,env=env,capture_output=True,text=True);log=p.stdout+p.stderr
            match=re.search(r'Ran (\d+) tests?',log);n=int(match.group(1)) if match else None
            skip=re.search(r'skipped=(\d+)',log);skipped=int(skip.group(1)) if skip else 0
            notes.append({'suite':lane,'seed':seed,'ran_including_skips':n,'skips':skipped,'exit':p.returncode,'elapsed_s':round(time.monotonic()-t,3),'error':None if not p.returncode else log[-380:]})
            (work/(lane.replace('/','-')+'-'+str(seed)+'.log')).write_text(log)
    old=r/ST/'omega_absolute_025/regression/REGRESSION-1480-025.json'
    Path(out).write_text(json.dumps({'runs':notes,'pass_definition':'exit 0 and not skipped. Repeated seeds are repeat executions, not new tests.','prior_1480':{'status':'historical receipt checked; not rerun by this runner','sha256':hashlib.sha256(old.read_bytes()).hexdigest()},'OEM_native_promotions':0},indent=2)+'\n')
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(s) for s in ('repo','out','osmium','pydep','work')];replay(**vars(p.parse_args()))
