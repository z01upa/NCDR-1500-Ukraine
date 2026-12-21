"""Build and independently reopen BOTH authored H26 full-container editions from qualified private inputs."""
import argparse, hashlib, json, os, subprocess, sys, time
from pathlib import Path
from factory_028 import enc,sh,check,S,P,compare
def run(base,archive,geo,owner,work):
    check(work.name.endswith('.NON_DRIVABLE') and not work.exists(),'fresh private LAB directory required')
    work.mkdir(); reports={};timings={}
    def call(label,script,*params):
        log=work/(label+'.json');err=work/(label+'.stderr')
        with log.open('xb') as f,err.open('xb') as e:
            start=time.monotonic()
            p=subprocess.Popen([sys.executable,'-B',str(script),*map(str,params)],stdout=f,stderr=e)
            _,status,usage=os.wait4(p.pid,0);p.returncode=os.waitstatus_to_exitcode(status)
        check(p.returncode==0,label+' failed: '+err.read_text()[-700:]);timings[label]={'elapsed_s':round(time.monotonic()-start,3),'peak_process_rss_kib_linux':usage.ru_maxrss}
        return json.loads(log.read_bytes())
    call('mp0',S/'mp0/compile_028.py','build',base,archive,geo,owner,work/'roads')
    for layout in ('a','b'):
        w=work/layout;w.mkdir();road=work/'roads'/(layout.upper()+'.COMPLETE.NON_DRIVABLE.mp0lab')
        search=w/'search.NON_DRIVABLE';fe=w/'graphic.NON_DRIVABLE.fealab';fi=w/'graphic.index.json';pack=w/'bundle.NON_DRIVABLE'
        sm=call('search-'+layout,S/'resources/search028.py','build','--repo',base,'--archive',archive,'--mp0',road,'--out',search,'--layout',layout)
        call('fea-'+layout,S/'navigation/fea_container_028.py',base,road,sh(road),search/'RD.NON_DRIVABLE.raw',fe,fi,'--search-manifest-pin',sh(search/'SEARCH.json'))
        f=S/'master/factory_028.py'
        pin=call('assemble-'+layout,f,base,'assemble',archive,geo,road,search,fe,fi,pack)['edition_pin']
        reports[layout]=call('street-'+layout,f,base,'street',archive,geo,pack,pin,'KHARKIV','KOSMICHNA')
        frame=call('view-'+layout,S/'navigation/viewer_028.py',base,pack,pin,'--png',w/'diagnostic.png')
        reports[layout]['render']=frame
    twins=compare(reports['a'],reports['b']);check(reports['a']['render']==reports['b']['render'],'physically equivalent editions render differently')
    result={'scope':'historic H26; no current road permissions or device acceptance','reports':reports,'twins':twins,
            'timings':timings,'private_work_bytes':sum(p.stat().st_size for p in work.rglob('*') if p.is_file()),'previous_regressions_counted_new':False}
    (work/'clean.json').write_bytes(enc(result));return result
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ['base','archive','h26_geometry','o27_owner','new_private_output']:p.add_argument(arg,type=Path)
    a=p.parse_args();v=run(a.base.resolve(),a.archive.resolve(),a.h26_geometry.resolve(),a.o27_owner.resolve(),a.new_private_output.absolute())
    print(json.dumps({'editions':v['twins']['edition_pins'],'proof':sh(a.new_private_output/'clean.json'),'native':False}))
