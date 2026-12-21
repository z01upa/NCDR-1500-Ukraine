"""Independent acceptance exercises on two REAL public code/evidence generations, not OEM media."""
import argparse, hashlib, json, multiprocessing, os, shutil, signal, sqlite3, subprocess, sys, tempfile, time
from contextlib import closing
from pathlib import Path
import acceptance_store as S

def must(b,msg):
    if not b:raise AssertionError(msg)
def cli(db,*args,code=0):
    p=subprocess.run([sys.executable,'-B',S.__file__,str(db),*map(str,args)],capture_output=True,text=True)
    must(p.returncode==code,(args,p.returncode,p.stderr))
    return json.loads(p.stdout) if p.stdout else p.stderr.strip()
def interrupt(db,root,permit):
    with closing(S.conn(db)) as cx:
        def pause(i):
            if i==20:
                permit.send('21 member writes pending');permit.close()
                signal.pause()
        S.ingest(cx,root,'026',pause)
def logical(db):
    with closing(sqlite3.connect(db.resolve().as_uri()+'?mode=ro',uri=True)) as cx:
        must(cx.execute('pragma integrity_check').fetchall()==[('ok',)],'sqlite integrity')
        rows=[tuple(row) for sql in [
            'select slot,pin from active order by slot',
            'select slot,pin from gen order by slot,pin',
            'select slot,pin,name,h from member order by slot,pin,name',
            'select h,b from content order by h'
        ] for row in cx.execute(sql)]
        h=hashlib.sha256()
        for row in rows:
            h.update(S.enc([x if type(x) is str else hashlib.sha256(x).hexdigest() for x in row]))
        return h.hexdigest()
def conduct(root):
    roots={r:root/f'omega_absolute_{r}' for r in S.BASES}
    with tempfile.TemporaryDirectory(prefix='qualify-store-') as tmp:
        w=Path(tmp); db=w/'lab.sqlite'
        cli(db,'init')
        seed=cli(db,'ingest-evidence','025',roots['025']);before=logical(db)
        def unchanged():
            must(cli(db,'verify')==seed and logical(db)==before,'previous active generation changed')
        abc=multiprocessing.get_context('fork')
        recv,send=abc.Pipe(duplex=False);child=abc.Process(target=interrupt,args=(db,roots['026'],send))
        child.start();send.close()
        try:
            must(recv.poll(10) and recv.recv()=='21 member writes pending','interruption not observed mid-write')
            child.kill();child.join(10);must(child.exitcode==-signal.SIGKILL,'not SIGKILL')
        finally:
            if child.is_alive():child.kill();child.join()
            recv.close()
        unchanged()
        with closing(S.conn(db)) as cx:
            pages=cx.execute('pragma page_count').fetchone()[0]
            must(cx.execute(f'pragma max_page_count={pages}').fetchone()[0]==pages,'quota setup')
            try:S.ingest(cx,roots['026'],'026')
            except sqlite3.OperationalError as e:must(e.sqlite_errorcode==sqlite3.SQLITE_FULL,'unexpected error: '+str(e))
            else:raise AssertionError('no SQLITE_FULL')
        unchanged()
        negatives=[]
        good_manifest=roots['026']/'SHA256-MANIFEST.txt'
        for case in ['incomplete source','same-size altered resource','foreign generation member','wrong manifest pin']:
            bad=w/'candidate';shutil.copytree(roots['026'],bad)
            obj=bad/'README.uk.md'
            if case=='incomplete source':obj.unlink()
            elif case=='same-size altered resource':
                with obj.open('r+b') as f:
                    v=f.read(1);f.seek(0);f.write(bytes([v[0]^1]))
            elif case=='foreign generation member':shutil.copyfile(roots['025']/'README.uk.md',obj)
            elif case=='wrong manifest pin':(bad/good_manifest.name).write_bytes(b'changed\n')
            reason=cli(db,'ingest-evidence','026',bad,code=2);must('REFUSED' in reason,'missing refusal');unchanged()
            shutil.rmtree(bad);negatives.append(case)
        results={}
        p1=subprocess.Popen([sys.executable,'-B',S.__file__,str(db),'ingest-evidence','026',str(roots['026'])],stdout=subprocess.PIPE)
        try:r=cli(db,'ingest-evidence','026',roots['026']);out=p1.communicate(timeout=20)[0]
        finally:
            if p1.poll() is None:p1.kill();p1.wait()
        must(p1.returncode==0 and json.loads(out)==r,'concurrent reconciliation failed')
        with closing(S.conn(db)) as cx:
            count=cx.execute('select count(*) from gen').fetchone()[0]
            must(count==2,'concurrent duplicate generation')
            old=S.verify(cx,S.PUBLIC,S.BASES['025']);must(old==seed,'old generation lost')
        stable=logical(db)
        for label in ('native','OEM','physical'):
            denial=cli(db,'release-guard','--claim',label,code=3)
            must(denial['allowed'] is False,'promotion')
        must(logical(db)==stable,'guard changed state')
        bad=w/'damaged.sqlite';shutil.copyfile(db,bad)
        with closing(sqlite3.connect(bad)) as cx:
            row=cx.execute('select c.rowid from content c join member m using(h) where m.pin=? and length(b)>0 limit 1',[S.BASES['026']]).fetchone()[0]
            with cx.blobopen('content','b',row) as b:
                byte=b.read(1);b.seek(0);b.write(bytes([byte[0]^1]))
            cx.commit()
        must('changed stored member' in cli(bad,'verify',code=2),'corrupt cache accepted')
        return {'scope':'exact committed public evidence/code bytes; not private editions, SDK or OEM',
            'initial':seed,'active_after_retry':r,'prior_still_readable':old==seed,'sha256_initial_logical_state':before,
            'sha256_final_logical_state':stable,'actual_sigkill_after_uncommitted_members':21,
            'quota_failure':'SQLITE_FULL, enforced by SQLite page quota; not exhaustion of host filesystem',
            'old_logical_state_unchanged_after_each_failure':True,'additional_rejections':negatives,
            'two_parallel_processes_same_output':True,'distinct_generations_after_concurrency':count,
            'cache_corruption_refused':True,'refused_promotions':['native','OEM','physical'],
            'no_acceptance_iso':True}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('campaigns',type=Path);a=p.parse_args()
    print(json.dumps(conduct(a.campaigns.resolve()),ensure_ascii=False,sort_keys=True,indent=2))
