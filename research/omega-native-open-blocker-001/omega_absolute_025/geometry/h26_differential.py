"""Replay the complete O22 cohort against dated source. Publish aggregate, keep row evidence private."""
import argparse,collections,hashlib,json,os,sqlite3,sys,tempfile
from contextlib import closing
from pathlib import Path
from neutral_geometry_025 import js,ro
def compare(base,archive,h26,current,private):
    base=Path(base);o=base/'research/omega-native-open-blocker-001'
    for p in [o/'omega_absolute_021/road',o/'omega_absolute_022/road',o/'omega_absolute_023/road',o/'omega_absolute_023/integration']:
        sys.path.insert(0,str(p))
    import h26_road_ledger_022, h26_points_021,h26_physical_023,geometry_tag_delta_023
    count=collections.Counter();detailhash=hashlib.sha256()
    with closing(ro(h26)) as old,closing(ro(current)) as new:
        def receipt(db):return json.loads(db.execute("select value from manifest where key='receipt'").fetchone()[0])
        oldr,newr=receipt(old),receipt(new)
        def ordered(db,k,i):return list(db.execute('SELECT target_kind,target_id,role FROM refs WHERE owner_kind=? AND owner_id=? ORDER BY ordinal',(k,i)))
        def waynodes(db,i):return list(db.execute("""SELECT r.target_id,n.lon_e7,n.lat_e7 FROM refs r LEFT JOIN objects n ON n.kind='node' AND n.id=r.target_id WHERE r.owner_kind='way' AND r.owner_id=? ORDER BY ordinal""",(i,)))
        with tempfile.TemporaryDirectory(dir=Path(private).parent) as tmp:
            work=Path(tmp)/'delta.jsonl'
            with work.open('wb') as f:
                class Sink:
                    def write(self,b):
                        s=json.loads(b); typ,i=s['typed_key'].split('/');i=int(i)
                        prior=old.execute('SELECT tags,version,stamp,lon_e7,lat_e7 FROM objects WHERE kind=? AND id=?',(typ,i)).fetchone()
                        hit=new.execute('SELECT tags,version,stamp,lon_e7,lat_e7 FROM objects WHERE kind=? AND id=?',(typ,i)).fetchone()
                        ms=ordered(old,typ,i)
                        if json.loads(prior[0])!=s['tags'] or (None if prior[1] is None else str(prior[1]))!=s['version'] or prior[2]!=s['timestamp']:raise ValueError('archive/index claim mismatch')
                        if typ=='way' and [r[1] for r in ms]!=s['ordered_nodes'] or typ=='relation' and [list(r) for r in ms]!=s['ordered_members']:raise ValueError('archive/index members mismatch')
                        flags=[];lt=json.loads(prior[0])
                        if hit is None:flags.append('ABSENT_IN_COMPARATOR_SCOPE')
                        else:
                            rt=json.loads(hit[0]); mt=ordered(new,typ,i)
                            if lt!=rt:flags.append('TAGS_CHANGED')
                            if lt.get('oneway')!=rt.get('oneway'):flags.append('ONEWAY_CHANGED')
                            if prior[1:3]!=hit[1:3]:flags.append('VERSION_OR_TIMESTAMP_CHANGED')
                            if ms!=mt:flags.append('ORDERED_REFS_CHANGED')
                            if typ=='node' and prior[3:]!=hit[3:]:flags.append('COORDINATES_CHANGED')
                            if typ=='way':
                                a=waynodes(old,i);b1=waynodes(new,i)
                                if len(a)<2 or len(b1)<2 or any(x is None or y is None for _,x,y in a+b1):flags.append('GEOMETRY_INCOMPLETE')
                                elif a!=b1:flags.append('GEOMETRY_CHANGED')
                        if not flags:flags=['UNCHANGED_EXPOSED_FIELDS']
                        for flag in flags:count[s['capture']+':'+flag]+=1
                        row=(js([typ,i,s['capture'],flags])+ '\n').encode();f.write(row);detailhash.update(row)
                receipt22=h26_road_ledger_022.compile_ledger(base,archive,Sink())
            if receipt22['record_count']!=38591:raise ValueError('truncated historical ledger')
            os.link(work,private)
        tagdelta=geometry_tag_delta_023.compare_indices(h26,current,expected_left=oldr['source_sha256'],expected_right=newr['source_sha256'])
    return {'schema':'omega025-full-h26-diff/v1','source_sha256':[oldr['source_sha256'],newr['source_sha256']],'same_scope_as_o23':newr['source_sha256']=='a60a488a1b9ca568bcbed72b86eb8b495fe2afbdad873db458cdb9dfdf2c7748','all_historical_records':receipt22['record_count'],'historical_record_sha256':receipt22['private_ledger_sha256'],'delta_statuses_overlap':dict(sorted(count.items())),'private_differential_sha256':detailhash.hexdigest(),'all_shared_identity_tag_delta':tagdelta,'historical16':h26_points_021.audit(base,archive),'historical20':h26_physical_023.audit(base,archive,h26,current),'unchanged_h26':True,'native_permissions':0}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ['base','archive','h26','current','private']:p.add_argument(k,type=Path)
    print(js(compare(**vars(p.parse_args()))))
