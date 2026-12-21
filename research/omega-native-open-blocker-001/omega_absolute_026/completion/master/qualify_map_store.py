"""Exercise participant writers/reader/failure recovery on two qualified, real H26 ways."""
import argparse, hashlib, json, multiprocessing, os, shutil, signal, sqlite3, tempfile
from contextlib import closing
from pathlib import Path
import acceptance_store as S
from qualify_store import cli, logical, must

def killable(db,args,send):
    with closing(S.conn(db)) as cx:
        def pause(i):
            if i==5:
                send.send('6');send.close();signal.pause()
        S.edition(cx,*args,hook=pause)
def check_twins(root1,root2):
    def files(root):
        return {p.relative_to(root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}
    left=files(root1);must(left==files(root2),'different clean twins');return len(left)
def qualify(repo,geo,old,old2,new,new2):
    o26=repo/'research/omega-native-open-blocker-001/omega_absolute_026'
    refs=json.loads(Path(S.__file__).with_name('H26-DETACHED-TWINS-026.json').read_bytes())
    x,y=[next(k for k,r in refs.items() if r['way']==w) for w in (89503763,23297170)]
    slot=S.MAP+'/h26'
    with tempfile.TemporaryDirectory(prefix='qualify-real-store-') as t:
        tmp=Path(t);db=tmp/'real.sqlite';cli(db,'init')
        prev=cli(db,'ingest-edition',repo,geo,old,x);before=logical(db)
        args=(repo,geo,new,y)
        ctx=multiprocessing.get_context('fork');recv,send=ctx.Pipe(False)
        proc=ctx.Process(target=killable,args=(db,args,send));proc.start();send.close()
        try:
            must(recv.poll(60) and recv.recv()=='6','no mid-write interception')
            # Previous active is readable while second edition stages under a writer lock.
            must(cli(db,'verify','--slot',slot,'--o26-root',o26)==prev,'uncommitted result visible')
            proc.kill();proc.join(10);must(proc.exitcode==-signal.SIGKILL,'unexpected child exit')
        finally:
            if proc.is_alive():proc.kill();proc.join()
            recv.close()
        must(logical(db)==before,'SIGKILL rollback incomplete')
        with closing(S.conn(db)) as cx:
            pages=cx.execute('pragma page_count').fetchone()[0]
            cx.execute(f'pragma max_page_count={pages}')
            try:S.edition(cx,*args)
            except sqlite3.OperationalError as e:must(e.sqlite_errorcode==sqlite3.SQLITE_FULL,'wrong quota error')
            else:raise AssertionError('quota did not trip')
        must(logical(db)==before,'SQLITE_FULL rollback incomplete')
        cli(db,'ingest-edition',repo,geo,new,x,code=2)
        bad=tmp/'bad.NON_DRIVABLE';shutil.copytree(new,bad)
        badfield=bad/'fields.NON_DRIVABLE/S5.fields';d=bytearray(badfield.read_bytes());d[-1]^=1;badfield.write_bytes(d)
        cli(db,'ingest-edition',repo,geo,bad,y,code=2);must(logical(db)==before,'bad inputs advanced pointer')
        curr=cli(db,'ingest-edition',repo,geo,new,y)
        member='fields.NON_DRIVABLE/S5.fields';actual=(new/member).read_bytes()
        samples=[]
        for off,n in ((0,8),(len(actual)-8,8),(len(actual),0)):
            sample=cli(db,'read-slice',slot,y,o26,member,off,n)
            must(bytes.fromhex(sample['hex'])==actual[off:off+n],'slice mismatch')
            samples.append({k:v for k,v in sample.items() if k!='hex'})
        cli(db,'read-slice',slot,x,o26,member,0,8,code=2)
        cli(db,'read-slice',slot,y,o26,member,len(actual),1,code=2)
        with closing(S.conn(db)) as cx:
            must(S.verify(cx,slot,x)==prev,'old edition lost')
            shared=cx.execute('select count(*) from member a join member b on a.name=b.name and a.h=b.h where a.pin=? and b.pin=?',(x,y)).fetchone()[0]
            count=cx.execute('select count(*) from content').fetchone()[0]
        return {'scope':'actual H26 private detached map-format generations; not complete resources or an OEM session',
          'two_independent_clean_directories_each':{x:check_twins(old,old2),y:check_twins(new,new2)},'seed':prev,'active_after_successful_retry':curr,
          'old_readable_during_write':True,'sigkill_after_uncommitted_member_writes':6,
          'sql_quota_full':True,'previous_state_preserved_after_process_death_and_quota_error':True,
          'real_same_length_changed_s5_and_wrong_parent_refused':True,'stale_cursor_pin_and_past_eof_refused':True,
          'old_generation_still_readable':True,'shared_unchanged_member_paths':shared,'unique_objects_including_manifests':count,
          'independent_private_file_slice_checks':samples,'physical_acceptance':False}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ['repo','geometry','old','old_twin','new','new_twin']:p.add_argument(name,type=Path)
    print(json.dumps(qualify(*(x.resolve() for x in vars(p.parse_args()).values())),indent=2,sort_keys=True))
