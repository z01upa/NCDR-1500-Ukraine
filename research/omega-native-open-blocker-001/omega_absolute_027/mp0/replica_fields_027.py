"""Compile actual destination-local copied S0/S5 fields; no OEM seam tokens."""
import argparse,collections,contextlib,json,os,sqlite3,struct,tempfile
from pathlib import Path
from urllib.parse import quote
from scale_fields_027 import core,qualify,readonly,sha,dump,must,inventory
from scale_read_027 import rdmetric,rq,read as read_owner
def bind(g,owner):
    owner=Path(owner)
    m=json.loads((owner/'BUILD.json').read_bytes())
    must(m['geometry_sha256']==sha(g) and inventory(owner)==m['artifacts'],'foreign owner edition')
    return m
def attach(db,p,alias):
    db.execute('attach database ? as '+alias,('file:'+quote(str(Path(p).resolve()),safe='/')+'?mode=ro&immutable=1',))
def material(base,g,owner,out):
    root=Path(out);must(root.name.endswith('.NON_DRIVABLE') and not root.exists() and not root.is_symlink(),'new private copy directory required')
    n=core(base);fp,profile=qualify(n,g);m=bind(g,owner)
    with tempfile.TemporaryDirectory(dir=root.parent) as tmp:
        t=Path(tmp)/'replica.NON_DRIVABLE';t.mkdir()
        with contextlib.closing(readonly(g)) as src,contextlib.closing(sqlite3.connect(t/'replicas.sqlite')) as c:
            attach(src,Path(owner)/'slots.sqlite','o')
            c.executescript('create table panels(id integer primary key,parcel int,s0 blob,s5 blob,n int); create table records(panel int,slot int,neutral_slot int,key text,a int,b int,owner_panel int,owner_slot int,primary key(panel,slot)) without rowid; create table holds(parcel int,neutral_slot int,key text,reason text,primary key(parcel,neutral_slot)) without rowid;')
            part=[];q={};idx=0;current=None
            def finish():
                nonlocal idx
                if not part:return
                pts=sorted(q);look={pt:i for i,pt in enumerate(pts)};raw=bytearray()
                for j,(ns,k,a,b,u,v,own,sl) in enumerate(part):
                    raw+=struct.pack('<HHI',look[u],look[v],n.length(u,v))
                    c.execute('insert into records values(?,?,?,?,?,?,?,?)',(idx,j,ns,k,a,b,own,sl))
                c.execute('insert into panels values(?,?,?,?,?)',(idx,current,n.support('s0').new_s0(pts),raw,len(q)));q.clear();part.clear();idx+=1
            order='asc' if m['layout']=='a' else 'desc'
            query='select p.parcel,p.slot,g.key,g.a,g.b,g.ax,g.ay,g.bx,g.by,o.panel,o.slot,h.reason from main.physical p join main.segments g using(key) left join o.s5 o on o.key=p.key left join o.holds h on h.key=p.key where p.copy=1 order by p.parcel '+order+',p.slot '+order
            for parcel,ns,k,a,b,ax,ay,bx,by,own,sl,why in src.execute(query):
                if own is None:
                    must(why,'missing owner disposition');c.execute('insert into holds values(?,?,?,?)',(parcel,ns,k,why));continue
                u=n.e5(ax),n.e5(ay);v=n.e5(bx),n.e5(by)
                if current!=parcel or len(part)>=1023 or q.get(u,a)!=a or q.get(v,b)!=b:finish()
                current=parcel;q[u]=a;q[v]=b;part.append((ns,k,a,b,u,v,own,sl))
            finish();c.commit()
        receipt={'schema':'omega027/replica-fields/1','status':'LAB_NON_DRIVABLE_NO_OEM_SEAM','profile':profile['profile'],'geometry_sha256':fp,'owner_build_sha256':sha(Path(owner)/'BUILD.json'),'layout':m['layout'],'replicas_sha256':sha(t/'replicas.sqlite'),'drivable':False}
        (t/'BUILD.json').write_bytes(dump(receipt));res=verify(base,g,owner,t)
        must(not root.exists() and not root.is_symlink(),'output appeared');os.rename(t,root);return res
def verify(base,g,owner,out):
    n=core(base);p=Path(out);must(p.name.endswith('.NON_DRIVABLE') and {x.name for x in p.iterdir()}=={'BUILD.json','replicas.sqlite'},'replica inventory');read_owner(base,g,owner)
    m=json.loads((p/'BUILD.json').read_bytes());must(m['status']=='LAB_NON_DRIVABLE_NO_OEM_SEAM' and m['geometry_sha256']==sha(g) and m['replicas_sha256']==sha(p/'replicas.sqlite') and m['owner_build_sha256']==sha(Path(owner)/'BUILD.json'),'replica hashes')
    with contextlib.closing(readonly(p/'replicas.sqlite')) as c:
        attach(c,g,'g');attach(c,Path(owner)/'slots.sqlite','o')
        copies=0;panels=0
        with (Path(owner)/'S5.body').open('rb') as own:
            for id,parcel,b0,b5,n0 in c.execute('select * from panels order by id'):
                pts,_=n.support('reader').s0(b0,n0);must(pts==sorted(set(pts)),'replica S0')
                rows=list(c.execute("""select r.slot,r.a,r.b,ph.key,r.key,g.a,g.b,g.ax,g.ay,g.bx,g.by,op.s5off+8*o.slot,o.panel,o.slot,r.owner_panel,r.owner_slot from records r left join g.physical ph on ph.parcel=? and ph.slot=r.neutral_slot and ph.copy=1 left join g.segments g on g.key=ph.key left join o.s5 o on o.key=r.key left join o.panels op on op.panel=o.panel where r.panel=? order by r.slot""",(parcel,id)))
                fields=list(struct.iter_unpack('<HHI',b5));must(len(fields)==len(rows) and len(fields)>0,'copy extents')
                typed={}
                for j,((u,v,l),(slot,a,b,source,k,ga,gb,ax,ay,bx,by,off,op,os_,rp,rs)) in enumerate(zip(fields,rows)):
                    must((k,a,b,op,os_)==(source,ga,gb,rp,rs) and j==slot and u!=v and pts[u]==(rq(ax),rq(ay)) and pts[v]==(rq(bx),rq(by)) and rdmetric(pts[u],pts[v])==l,'copy typed identity')
                    must(typed.setdefault(u,a)==a and typed.setdefault(v,b)==b,'copy merged typed points')
                    own.seek(off+4);must(own.read(4)==struct.pack('<I',l),'copy/owner metric differed')
                must(set(typed)==set(range(n0)),'unreferenced copy coordinate')
                copies+=len(rows);panels+=1
        held=c.execute('select count(*) from holds').fetchone()[0];total=c.execute('select count(*) from g.physical where copy=1').fetchone()[0]
        must(copies+held==total and c.execute('select count(*) from holds h left join o.holds o using(key) left join g.physical p on (p.parcel,p.slot,p.copy)=(h.parcel,h.neutral_slot,1) where p.key is not h.key or o.reason is not h.reason').fetchone()[0]==0,'copy partition')
        must(c.execute('select count(*) from (select p.parcel,r.neutral_slot from records r join panels p on p.id=r.panel union select parcel,neutral_slot from holds)').fetchone()[0]==total,'non-unique placement')
        return {**m,'destination_panels':panels,'actual_copied_s5':copies,'neutral_copy_occurrences':total,'held_copies':held,'native_seam_transitions':0,'native_permissions':0}
if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('action',choices=('build','verify'));ap.add_argument('base');ap.add_argument('geometry');ap.add_argument('owner');ap.add_argument('output');a=ap.parse_args()
    print(json.dumps((material if a.action=='build' else verify)(a.base,a.geometry,a.owner,a.output),sort_keys=True))
