"""Run the H25 authentic IL parser leaf on the 27 distinct original CE exceptions."""
from pathlib import Path
import argparse,json,sys
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'h25_process'))
from il_ce_target_paths import CASES
from il_native_record import run
def check(modules, vm, db):
    request={'same_arms_controls':{str(i):{'indices':[p,h,o,t,None]}
              for i,(p,h,o,t) in enumerate(CASES)},'directed_reverse_different_head_sample':[]}
    result=run(modules,vm,db,request)
    assert result['region']=='CEZ'
    got={(r['key']>>12,r['key']&0xfff,r['owner'],r['target']) for r in result['authentic_record_projection']}
    assert got==set(CASES) and len(result['authentic_record_projection'])==27
    result['case_set']='H24/H25 original CE lacking exact target association at stored S4 owner head'
    return result
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('modules',type=Path);p.add_argument('vm',type=Path);p.add_argument('ce_db',type=Path)
    a=p.parse_args()
    print(json.dumps(check(a.modules,a.vm,a.ce_db),sort_keys=True,indent=2))
