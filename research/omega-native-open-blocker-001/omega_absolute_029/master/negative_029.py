"""Destructive cases use private duplicate authored SQLite LAB locators, never input resources."""
import argparse,json,sqlite3,tempfile,shutil
from pathlib import Path
from contextlib import closing
from factory_029 import ro,pin,need,validate_against,query,build
def controls(repo,archive,geo,bundle,ap,bd,bp):
    base=Path(ap);b=Path(bd);p0=pin(base);ref=pin(b);rr={}
    with closing(ro(base)) as d:
        edition=d.execute("select v from meta where k='edition'").fetchone()[0]
        validate_against(d,b)
        where='WHERE (panel,slot)=(SELECT panel,slot FROM s5 WHERE fa=0 and fb=0 and rd is null LIMIT 1)'
        tests={'missing_logical_edge':'delete from s5 '+where,'metric_changed_same_topology':'update s5 set metric=metric+1 '+where,
               'foreign_admin_owner':'update road set city=city+70 where rd=1','false_coordinate_correspondence':'update node set x=x+1 where id=(select min(id) from node)',
               'unwitnessed_movement_permission':'alter table s5 add column drive_allowed integer default 1',
               'typed_endpoint_mismatch':'update s5 set ia=ia+10000 '+where,
               'missing_cross_resource_dependency':'delete from road where rd=2'}
    for k,sql in tests.items():
        with tempfile.TemporaryDirectory() as t:
            damaged=Path(t)/'copy.sqlite';shutil.copyfile(base,damaged)
            with closing(sqlite3.connect(damaged)) as c:c.execute(sql);c.commit()
            with closing(ro(damaged)) as c:
                try:validate_against(c,b)
                except (ValueError,sqlite3.Error) as e:rr[k]=str(e)
                else:raise AssertionError('accepted '+k)
    try:query(base,p0,bp,False,(0,0))
    except ValueError as e:rr['foreign_generation_lookup']=str(e)
    else:raise AssertionError('generation accepted')
    try:build(repo,archive,geo,bundle,bp,base)
    except (ValueError,sqlite3.Error,RuntimeError,OSError) as e:rr['foreign_generation_rebuild']=str(e)
    else:raise AssertionError('foreign input overwrote admitted index')
    need(pin(base)==p0 and pin(b)==ref,'active generation changed after a refusal')
    return dict(scope='authored LAB locator',refusals=rr,reference_sha256=ref,previous_active_sha256=p0,active_survived=True,historical_SIGKILL_SQLITE_FULL='unchanged baseline controls, not counted here',uncheckable='real PDX, IOF and IL have no admitted H26/dated rows; do not claim rejection of a nonexistent new resource',native_accepted=0)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('repo','archive','geo','bundle','ap','bd','bp'):p.add_argument(k)
    print(json.dumps(controls(**vars(p.parse_args())),indent=2,sort_keys=True))
