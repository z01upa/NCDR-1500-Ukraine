"""Exercise semantic reproving, generation rollback and recovery on actual candidate A/B.
This is not an emulator, SDK, native mount or physical conformance test.
"""
import argparse, contextlib, hashlib, json, multiprocessing, os, shutil, signal, sqlite3, struct, tempfile
from pathlib import Path
from factory_027 import init_store,Bundle, audit, tx, verify_store, slot, pack, sha, enc
from master_fields_027 import must
def body_update(base,root,pin,out,kind):
    # Rehash all levels *including* producer manifests, not just a flip below the hash layer.
    with Bundle(base,root,pin) as b:
        work=out.parent/(kind+'-source');work.mkdir()
        data={}
        for k in b.keys():
            dest=work/k
            with b.open(k) as f,dest.open('xb') as g:shutil.copyfileobj(f,g,1<<20)
            data[k]=dest
        def update(k,v):data[k].write_bytes(enc(v))
        def obj(k):return json.loads(data[k].read_bytes())
        def record(k):p=data[k];return {'bytes':p.stat().st_size,'sha256':sha(p)}
        if kind=='metric':
            with data['MP0.S5'].open('r+b') as f:
                f.seek(4);n=struct.unpack('<I',f.read(4))[0];f.seek(4);f.write(struct.pack('<I',n+1))
            mp=obj('MP0.BUILD');mp['artifacts']['S5.body']=record('MP0.S5');update('MP0.BUILD',mp)
            if 'S7.EDITION' in data:
                ed=obj('S7.EDITION');ed['mp0_manifest_sha256']=sha(data['MP0.BUILD']);update('S7.EDITION',ed)
        elif kind=='viewport':
            from view_027 import HEAD,ROW
            with data['FEA.VIEW'].open('r+b') as f:
                f.seek(HEAD.size);x=list(ROW.unpack(f.read(ROW.size)));must(x[5]<x[7],'inapplicable mutation')
                x[7]-=1;f.seek(HEAD.size);f.write(ROW.pack(*x))
            view=obj('FEA.EDITION');view['members']['FEA.VIEW']=record('FEA.VIEW');update('FEA.EDITION',view)
        else:raise ValueError(kind)
        return pack(base,out,b.profile,b.geometry_sha256,b.layout,{k:(p,p.stat().st_size,sha(p)) for k,p in data.items()})
def commit(base,dbp,p,pin,name,hook=None,limit=False):
    m=tx(base)
    with contextlib.closing(m.conn(dbp)) as db:
        if limit:
            pages=db.execute('pragma page_count').fetchone()[0];db.execute('pragma max_page_count='+str(pages))
        f=p/'OFFLINE-EDITION.json'
        m.activate(db,p,slot(name),pin,f,m.rows_map(f.read_bytes()),hook)
def lock_writer(base,db,b,pin,name,pipe):
    def pause(i):
        if i==0:pipe.send(True);pipe.close();signal.pause()
    commit(base,db,b,pin,name,pause)
def execute(base,geo,a,pa,b,pb):
    with tempfile.TemporaryDirectory() as folder:
        t=Path(folder);db=t/'active.sqlite'
        prior=audit(base,geo,a,pa);next_=audit(base,geo,b,pb);name=prior['profile']
        must(prior['physical_fields']['logical_field_sha256']==next_['physical_fields']['logical_field_sha256'] and pa!=pb,'expect real logically equivalent twins')
        init_store(base,db)
        commit(base,db,a,pa,name);before=verify_store(base,db,name,pa)
        refused={}
        for kind in ('metric','viewport'):
            forged=t/(kind+'.NON_DRIVABLE');pin=body_update(base,a,pa,forged,kind)
            try:audit(base,geo,forged,pin)
            except ValueError as e:
                must(str(e)=={'metric':'S5 metric differs from independent readback','viewport':'viewport extent disagrees with actual physical strokes'}[kind],'unexpected failure: '+str(e))
                refused[kind]={'rehashed_edition':pin,'specific_verifier':str(e)}
            else:raise AssertionError('content error accepted: '+kind)
        ctx=multiprocessing.get_context('fork');rx,sd=ctx.Pipe(duplex=False)
        kid=ctx.Process(target=lock_writer,args=(base,db,b,pb,name,sd));kid.start();sd.close()
        try:
            must(rx.poll(30) and rx.recv(),'writer not in transaction')
            must(verify_store(base,db,name,pa)==before,'reader observed uncommitted generation')
            kid.kill();kid.join(10);must(kid.exitcode==-signal.SIGKILL,'process not killed during transaction')
        finally:
            if kid.is_alive():kid.kill();kid.join()
            rx.close()
        must(verify_store(base,db,name,pa)==before,'previous generation changed after process death')
        try:commit(base,db,b,pb,name,limit=True)
        except sqlite3.OperationalError as e:must(e.sqlite_errorcode==sqlite3.SQLITE_FULL,'unexpected SQLite error')
        else:raise AssertionError('expected SQLite quota to fail')
        must(verify_store(base,db,name,pa)==before,'previous generation changed on capacity failure')
        commit(base,db,b,pb,name);after=verify_store(base,db,name,pb)
        try:verify_store(base,db,name,pa)
        except ValueError as e:must(str(e)=='stale active generation','wrong refusal')
        else:raise AssertionError('old pin accepted as current')
        return {'scope':'NEW PHYSICAL COHORTS: existing O26 transaction engine applied; distinct from old regression count',
          'profile':name,'previous_pin':pa,'successful_retry_pin':pb,'tamper_refused_after_rehash':refused,
          'previous_readable_during_uncommitted_update':True,'SIGKILL':{'exit':kid.exitcode,'active_preserved':True},
          'SQLITE_FULL':{'code':sqlite3.SQLITE_FULL,'active_preserved':True},'old_pin_rejected_as_current':True,
          'cas_bytes_active':after['bytes'],'journal_mode':'WAL','sync':'FULL','native':False,'release':False}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('base','geometry','a','pa','b','pb'):p.add_argument(key,type=str if key in ('pa','pb') else Path)
    x=p.parse_args();print(json.dumps(execute(x.base,x.geometry,x.a,x.pa,x.b,x.pb),sort_keys=True,indent=2))
