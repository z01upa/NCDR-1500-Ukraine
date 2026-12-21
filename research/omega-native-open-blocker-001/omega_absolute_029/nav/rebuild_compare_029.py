"""Two fresh processes, one packed and one raw. Compare retained atoms, independent rereads and measured outputs."""
import argparse,hashlib,json,os,resource,subprocess,sys,time
from pathlib import Path
from multiscale_029 import need, pin,setup,reader
def run(repo,source,old,oldsha,reference,refsha,outdir):
    outdir=Path(outdir);outdir.mkdir(exist_ok=False,parents=False);need(pin(reference)==refsha,'different packed reference')
    results={}
    for mode in ('packed','raw'):
        target=outdir/(mode+'.NON_DRIVABLE.fealab');cmd=[sys.executable,'-B',str(Path(__file__).resolve().with_name('multiscale_029.py')),'--repo',str(repo),'build','--source',str(source),'--input',str(old),'--sha256',oldsha,'--output',str(target),'--packing',mode]
        with (outdir/(mode+'.json')).open('xb') as f:
            start=time.perf_counter()
            with subprocess.Popen(cmd,stdout=f) as proc:
                pid,status,ru=os.wait4(proc.pid,0);proc.returncode=os.waitstatus_to_exitcode(status);need(proc.returncode==0,'fresh compile failed')
            elapsed=time.perf_counter()-start
        dat=json.loads((outdir/(mode+'.json')).read_text());results[mode]=dict(fea_sha256=pin(target),output_bytes=target.stat().st_size,elapsed_seconds=round(elapsed,4),process_peak_rss_kib=ru.ru_maxrss,selected_atoms=dat['matching']['selected_atoms'],records=dat['actual_type190_records'])
    need(results['packed']['fea_sha256']==refsha and results['raw']['fea_sha256']!=refsha,'reproducibility or distinct physical edition did not hold')
    # Compare physical decoded cell bytes with ordered cell counts, not only a high-level manifest.
    setup(repo)
    with reader(repo,reference,refsha) as (a,la,h),reader(repo,outdir/'raw.NON_DRIVABLE.fealab',results['raw']['fea_sha256']) as (b,lb,hb):
        for j in range(4):
            need(la[j][:-1]==lb[j][:-1],'different level geometry/selectors')
            for i,(ra,rb) in enumerate(zip(a.layers[j],b.layers[j],strict=True)):
                need(ra[2:]==rb[2:] and (not ra[3] or a.cell(j,i)==b.cell(j,i)),'different physical cell content')
    return dict(editions=results,packed_matches_previous_clean_build=True,all_decoded_cells_match=True,physical_packing_changes_not_edge_id_changes=True,native=False)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('repo','source','old','oldsha','reference','refsha','outdir'):p.add_argument(k)
    a=p.parse_args();print(json.dumps(run(**vars(a)),sort_keys=True,indent=2))
