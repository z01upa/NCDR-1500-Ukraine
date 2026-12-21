"""Reproduce twin builds, incremental policy/civic updates, local CAS fault isolation.
Uses a supplied real archived regional index, plus clearly labelled test-only source mutations.
"""
import argparse,concurrent.futures,contextlib,json,multiprocessing,os,resource,sqlite3,subprocess,sys,tempfile,time
from pathlib import Path
import master_cli as mf

def synthetic(idx,out,mode):
    """New isolated variation of a real extract for dependency regression; never an OSM snapshot."""
    sql={'civic':("SELECT kind,id,tags FROM objects WHERE json_type(tags,'$.addr:housenumber') IS NOT NULL ORDER BY kind,id LIMIT 1",'addr:housenumber','-fixture'),
         'rule':("SELECT kind,id,tags FROM objects WHERE kind='relation' AND json_type(tags,'$.restriction') IS NOT NULL ORDER BY kind,id LIMIT 1",'restriction','omega025:unknown:test')}
    where,field,value=sql[mode]
    with contextlib.closing(mf.source.dbopen(idx)) as a,contextlib.closing(sqlite3.connect(out)) as b:
        a.backup(b);old=json.loads(b.execute("select value from manifest where key='receipt'").fetchone()[0]);row=b.execute(where).fetchone()
        if row is None:raise ValueError('required real control not found: '+mode)
        k,i,j=row;t=json.loads(j);t[field]=t[field]+value if mode=='civic' else value
        b.execute("update objects set tags=? where kind=? and id=?",(mf.osm.canon(t),k,i))
        for sqltext in ('DELETE FROM manifest','DROP INDEX ref_target','DROP VIEW missing_references'):b.execute(sqltext)
        h=mf.cas.digest(mf.encoded(['test-only',old['index_sha256'],k,i,field,t[field]]))
        mf.osm.finish(b,h,None,'mutation-only',{'not_a_real_source':True,'parent_index':old['index_sha256'],'changed':[k,i,field]});b.commit()

def run(store,idx,profile='kosmichna',**kw):return mf.packstore(store,idx,mf.file_sha(idx),profile,**kw)
def terminate_before(store,index):
    def stop(k):
        if k=='before_active':os._exit(62)
    run(store,index,hook=stop)

def replay(root,index):
    root=Path(root);root.mkdir();idx=Path(index);S=lambda k:root/(k+'.FACTORY.NON_DRIVABLE')
    t=time.perf_counter()
    def go(k):
        start=time.perf_counter();cp=subprocess.run([sys.executable,'-B',str(mf.HOME/'master_cli.py'),'compile','--store',str(S(k)),'--index',str(idx),'--index-pin',mf.file_sha(idx),'--profile','kosmichna'],capture_output=True,text=True)
        if cp.returncode!=0:raise ValueError(cp.stderr)
        return {'build':json.loads(cp.stdout),'seconds':round(time.perf_counter()-start,5)}
    with concurrent.futures.ThreadPoolExecutor(2) as ex:twin=list(ex.map(go,['A','B']))
    x,y=twin;original=x['build']['generation'];compare=mf.diff(S('A'),S('B'))
    assert compare['identical_generations'] and not compare['different_products']
    repeat=run(S('A'),idx);assert not repeat['rebuilt']
    # Same path for two independent processes as well: the directory-inode lock must serialize publication.
    with concurrent.futures.ThreadPoolExecutor(2) as ex:race=list(ex.map(go,['contended','contended']))
    concurrent_rebuild_counts=sorted(len(r['build']['rebuilt']) for r in race)
    assert all(r['build']['generation']==original for r in race) and concurrent_rebuild_counts==[0,len(x['build']['rebuilt'])]
    variants={}
    for mode in ('rule','civic'):
        j=root/(mode+'.sqlite');synthetic(idx,j,mode)
        # Always compare each mutation to untouched source, never apply fixture to real data.
        run(S('A'),idx);u=run(S('A'),j);cold=run(S('fresh-'+mode),j)
        assert u['incremental_detail'].get('render') and u['incremental_detail'].get('geometry') and u['generation']==cold['generation'],(mode,u['generation'],cold['generation'])
        if mode=='rule':assert u['incremental_detail'].get('addresses') and 'semantics' in u['rebuilt'] and u['objects']['policy.jsonl']!=repeat['objects']['policy.jsonl']
        if mode=='civic':assert 'semantics' in u['reused'] and u['objects']['policy.jsonl']==repeat['objects']['policy.jsonl'] and u['objects']['addresses.sqlite']!=repeat['objects']['addresses.sqlite']
        variants[mode]={'difference':mf.diff(S('A'),S('A'),original,u['generation']),'selective_detail':u['incremental_detail'],'rebuilt':u['rebuilt'],'reused':u['reused'],'matches_independent_clean':True,'fixture_not_an_osm_edit':True}
    run(S('A'),idx);p=multiprocessing.get_context('fork').Process(target=terminate_before,args=(S('A'),root/'rule.sqlite'));p.start();p.join(60)
    if p.is_alive():p.kill();p.join();raise RuntimeError('timeout')
    assert p.exitcode==62;recovery=mf.FactoryStore(S('A')).recover(True);assert recovery['orphan_transactions'] and mf.check(S('A'))['generation']==original
    fault={}
    for kind in ('space','pin'):
        try:
            if kind=='space':run(S('A'),idx,reserve=1<<61)
            else:mf.packstore(S('A'),idx,'0'*64,'kosmichna')
        except (ValueError,OSError) as e:fault[kind]=type(e).__name__
        else:raise ValueError('fault was ignored')
        assert mf.check(S('A'))['generation']==original
    # Only a designated disposable store; damage is detected, not silently repaired.
    bad=run(S('quarantine'),idx);obj=mf.FactoryStore(S('quarantine')).object(bad['objects']['geometry.sqlite']['sha256'])
    with obj.open('r+b') as f:f.write(b'X')
    try:mf.check(S('quarantine'))
    except ValueError:fault['corrupt_blob']='REJECTED'
    else:raise ValueError('accepted corrupt cached object')
    return {'status':mf.STATUS,'scope':'bounded real archival geographic control; mutation checks are not new source data','physical':False,'original_generation':original,'twins':compare,'same_store_concurrent_rebuilt_counts':concurrent_rebuild_counts,'seconds_twins':[a['seconds'] for a in twin],'seconds_suite':round(time.perf_counter()-t,5),'runner_rss_kib_linux':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'peak_single_child_rss_kib_linux':resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,'repeat_rebuilt':repeat['rebuilt'],'variants':variants,'faults':fault,'interrupted_before_publication':True,'recovered_owned_orphans':len(recovery['orphan_transactions']),'original_generation_intact':mf.check(S('A'),deep=True),'original_outputs':repeat['objects']}
if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('index');a.add_argument('fresh_workdir');args=a.parse_args()
    print(json.dumps(replay(args.fresh_workdir,args.index),indent=2,sort_keys=True))
