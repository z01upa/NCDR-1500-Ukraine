"""Transactional LAB acceptance store. Receipts and map components never share an active slot."""
import argparse, hashlib, json, os, re, sqlite3, sys
from contextlib import closing
from pathlib import Path, PurePosixPath

BASES={'025':'ebcdb1cb44e3117b1dc8f387a330a718f4ab3f99ae59f32073f574824911c28e','026':'7bf9b600694e1a4c495799bea07d7f2dfb3fdc82a99a8e9c02e3044b8dde4161'}
PUBLIC='public-evidence'; MAP='detached-format-components'
HIST='regression/MASTER-FIVE-TWINS-026.json'
HIST_PIN='e378b21a222d0a8b7fe22c5c575fcd80a2b63ad0e6aaf1fd9684680f091c4100'
CHUNK=65536
NO={'physical':'PHYSICAL_NO_GO','native':'NATIVE_FORMAT_UNVERIFIED','OEM':'OEM_BLOCKED_EXTERNAL','release':False}

def check(b,msg):
    if not b: raise ValueError(msg)
def digest(b): return hashlib.sha256(b).hexdigest()
def enc(obj): return (json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=False)+'\n').encode()
def key(s):
    q=PurePosixPath(s)
    check(not q.is_absolute() and '..' not in q.parts and str(q)==s and all(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*',n) for n in q.parts),'noncanonical name')
    return s
def file(root,name):
    p=root/key(name)
    check(p.is_file() and p.resolve()==root/p.relative_to(root),'irregular or missing file: '+name)
    return p
def rows_public(manifest):
    rows=[]
    for line in manifest.decode().splitlines():
        m=re.fullmatch(r'([0-9a-f]{64})  \./(.+)',line)
        check(m,'invalid manifest'); rows.append((key(m[2]),m[1]))
    check(len(rows)==len(set(n for n,_ in rows)),'repeated manifest key')
    return rows
def rows_map(manifest):
    m=json.loads(manifest); check(m.get('kind')=='authored-lab' and m.get('schema')=='ncdr.offline-edition/1','unsupported edition')
    return [(key(r['path']),r['sha256']) for r in m['files']]
def known_editions(root):
    b=file(root,HIST).read_bytes();check(digest(b)==HIST_PIN,'reference for private editions changed')
    h26=Path(__file__).with_name('H26-DETACHED-TWINS-026.json').read_bytes();check(digest(h26)=='6d49b4b2b64ec9618a7fe4eb93a534875213c7a6ecfa9f53232e409e8a1f71b1','H26 reference changed')
    return dict({x['edition_sha256']:x for x in json.loads(b)['profiles']},**json.loads(h26))
def conn(p,init=False):
    if init:
        p.parent.resolve(strict=True); fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600); os.close(fd)
    db=sqlite3.connect(p.resolve(strict=True).as_uri()+'?mode=rw',uri=True,timeout=20)
    db.execute('pragma foreign_keys=on')
    db.execute('pragma synchronous=FULL')
    if init:
        db.executescript("""pragma application_id=1328682550;
        create table content(h text primary key, b blob not null);
        create table gen(slot text not null, pin text not null references content(h), primary key(slot,pin));
        create table member(slot text, pin text, name text, h text not null references content(h), primary key(slot,pin,name),foreign key(slot,pin) references gen(slot,pin));
        create table active(slot text primary key, pin text not null, foreign key(slot,pin) references gen(slot,pin));""")
    check(db.execute('pragma application_id').fetchone()[0]==1328682550,'not an O26 lab store')
    return db
def put(db,p,h):
    st=p.stat()
    row=db.execute('select rowid,length(b) from content where h=?',(h,)).fetchone()
    if row: check(row[1]==st.st_size,'cached length changed')
    else:
        rid=db.execute('insert into content values(?,zeroblob(?))',(h,st.st_size)).lastrowid
    with p.open('rb') as f:
        sha=hashlib.sha256()
        blob=None if row else db.blobopen('content','b',rid)
        try:
            for b in iter(lambda:f.read(CHUNK),b''):
                sha.update(b)
                if blob is not None: blob.write(b)
        finally:
            if blob is not None: blob.close()
        check(sha.hexdigest()==h,'input digest mismatch: '+p.name)
def activate(db,root,slot,pin,proof,rows,hook=None):
    db.execute('begin immediate')
    try:
        put(db,proof,pin)
        db.execute('insert or ignore into gen values(?,?)',(slot,pin))
        for i,(name,h) in enumerate(rows):
            put(db,file(root,name),h)
            db.execute('insert or ignore into member values(?,?,?,?)',(slot,pin,name,h))
            if hook: hook(i)
        verify(db,slot,pin)
        db.execute('insert or replace into active values(?,?)',(slot,pin))
        db.commit()
    except BaseException:
        db.rollback(); raise
def verify(db,slot,pin):
    x=db.execute('select b from content where h=?',(pin,)).fetchone()
    check(x and digest(x[0])==pin,'lost or changed edition manifest')
    if slot==PUBLIC:
        check(pin in BASES.values(),'unknown public evidence')
        expected=rows_public(x[0])
    else:
        check(slot.startswith(MAP+'/'),'invalid slot')
        expected=rows_map(x[0])
    actual=db.execute('select name,h from member where slot=? and pin=? order by name',(slot,pin)).fetchall()
    check(actual==sorted(expected),'mixed generation index')
    n=0
    for name,h in actual:
        row=db.execute('select rowid from content where h=?',(h,)).fetchone()
        check(row,'member missing')
        with db.blobopen('content','b',row[0],readonly=True) as b:
            n+=len(b);sha=hashlib.sha256()
            for chunk in iter(lambda:b.read(CHUNK),b''):sha.update(chunk)
            check(sha.hexdigest()==h,'changed stored member: '+name)
    return {'slot':slot,'pin':pin,'members':len(expected),'bytes':n,'status':NO}
def ingest(db,root,rev,hook=None):
    root=root.resolve(strict=True);p=file(root,'SHA256-MANIFEST.txt');data=p.read_bytes()
    check(digest(data)==BASES[rev],'unknown reference manifest')
    activate(db,root,PUBLIC,BASES[rev],p,rows_public(data),hook)
def edition(db,repo,geo,root,pin,hook=None):
    root=root.resolve(strict=True)
    base=repo.resolve(strict=True)/'research/omega-native-open-blocker-001/omega_absolute_026'
    qualified=known_editions(base)
    check(pin in qualified,'edition was not qualified in the independent paired-build controls')
    sys.path.insert(0,str(base/'master')); os.environ['OMEGA_BASE']=str(repo.resolve()); import format_factory_026 as worker
    expected=qualified[pin]
    result=worker.open_generation(geo,root,pin)
    check(result['edition_sha256']==pin and result['source']['geometry_db_sha256']==expected['source_geometry_sha256'] and result['crosscheck']['graphic_physical_join']['oriented_matches']==expected['oriented_stroke_matches'],'edition qualification mismatch')
    proof=file(root,'OFFLINE-EDITION.json');slot=MAP+'/'+expected['profile']
    activate(db,root,slot,pin,proof,rows_map(proof.read_bytes()),hook);return slot
def report(db,slot,qualified=None):
    row=db.execute('select pin from active where slot=?',(slot,)).fetchone();check(row,'no active generation')
    if slot!=PUBLIC:
        check(qualified is not None and row[0] in qualified and slot==MAP+'/'+qualified[row[0]]['profile'],'unqualified map generation')
    return verify(db,slot,row[0])
def read_slice(db,slot,pin,root,name,start,size):
    """Pin an active snapshot for the entire verify+read, independent of concurrent writers."""
    db.execute('begin')
    try:
        state=report(db,slot,known_editions(root.resolve()) if slot!=PUBLIC else None)
        check(state['pin']==pin,'active edition differs from caller pin')
        row=db.execute('select c.rowid,length(b) from content c join member m using(h) where slot=? and pin=? and name=?',(slot,pin,key(name))).fetchone()
        check(row and 0<=start<=row[1] and 0<=size<=min(65536,row[1]-start),'member absent or out-of-range slice (maximum 65536)')
        with db.blobopen('content','b',row[0],readonly=True) as blob:
            blob.seek(start);data=blob.read(size)
        return {'pin':pin,'member':name,'size':size,'start':start,'hex':data.hex(),'sha256':digest(data),'scope':'LAB_OFFLINE'}
    finally:
        db.rollback()
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('database',type=Path);s=p.add_subparsers(dest='cmd',required=True)
    s.add_parser('init');v=s.add_parser('ingest-evidence');v.add_argument('revision',choices=BASES);v.add_argument('root',type=Path)
    v=s.add_parser('ingest-edition');v.add_argument('repo',type=Path);v.add_argument('geometry',type=Path);v.add_argument('directory',type=Path);v.add_argument('pin')
    v=s.add_parser('verify');v.add_argument('--slot',default=PUBLIC);v.add_argument('--o26-root',type=Path)
    v=s.add_parser('read-slice');v.add_argument('slot');v.add_argument('pin');v.add_argument('o26_root',type=Path);v.add_argument('member');v.add_argument('start',type=int);v.add_argument('size',type=int)
    v=s.add_parser('release-guard');v.add_argument('--claim',choices=['physical','native','OEM'],default='physical')
    a=p.parse_args()
    with closing(conn(a.database,a.cmd=='init')) as db:
        if a.cmd=='init':r={'initialised':True}
        elif a.cmd=='ingest-evidence':
            ingest(db,a.root,a.revision);r=report(db,PUBLIC)
        elif a.cmd=='ingest-edition':
            slot=edition(db,a.repo,a.geometry,a.directory,a.pin);r=verify(db,slot,a.pin)
        elif a.cmd=='verify':
            r=report(db,a.slot,known_editions(a.o26_root.resolve()) if a.o26_root else None)
        elif a.cmd=='read-slice':r=read_slice(db,a.slot,a.pin,a.o26_root,a.member,a.start,a.size)
        else:
            r={'claim':a.claim,'allowed':False,'reason':NO[a.claim],'scope':'lab receipt or detached components cannot promote an OEM or physical criterion'}
            print(json.dumps(r,sort_keys=True));return 3
    print(json.dumps(r,sort_keys=True));return 0
if __name__=='__main__':
    try:sys.exit(main())
    except (ValueError,OSError,sqlite3.Error,RuntimeError,KeyError) as ex:print('REFUSED: '+str(ex),file=sys.stderr);sys.exit(2)
