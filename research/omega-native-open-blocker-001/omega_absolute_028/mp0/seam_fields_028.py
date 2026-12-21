"""Compile ordinary S0 / S2 coordinate streams and attributable S5 field spans
for both ends of O25 boundary crossings. Never produces MP0 pages or permissions."""
import argparse, collections, contextlib, hashlib, json, os, sqlite3, struct, sys, tempfile
from pathlib import Path
from compile_028 import D, need, fp, ro, sha, js, xy
def support(base):
    sys.path.insert(0,str(Path(base)/D/'omega_absolute_027/mp0'))
    import scale_fields_027 as mod
    return mod,mod.core(base)
def bufhash(rows):
    h=hashlib.sha256()
    for row in rows:h.update((json.dumps(tuple(row),separators=(',',':'))+'\n').encode())
    return h.hexdigest()
QUERY="""select p.key,p.parcel,c.parcel,s.a,s.b,s.ax,s.ay,s.bx,s.by,t.x,t.y,u.x,u.y
from physical c join physical p on p.key=c.key and p.copy=0 join segments s on s.key=c.key
join parcels t on t.id=p.parcel join parcels u on u.id=c.parcel where c.copy=1"""
SCHEMA="""
create table meta(k text primary key,v text) without rowid;
create table pages(parcel integer primary key,nlocal int,nforeign int,local blob,foreign_xy blob,geometry blob,typemask blob);
create table links(parcel int,slot int,key text,other int,a int,b int,primary key(parcel,slot),unique(parcel,key)) without rowid;
create index links_by_key on links(key);
create table held(key text primary key,why text) without rowid;
"""
def setup(db,geo,owner):
    db.execute('attach database ? as o',(ro(Path(owner)/'slots.sqlite'),))
    # O27 generated actual owner piece. Only select the sparse boundary set.
    return db.execute("""with b as ("""+QUERY+""") select b.*,d.panel,pn.s5off+8*d.slot,
        pn.s0off,pn.s0size,s0.slot,s0.node,s1.slot,s1.node,
        (select count(*) from o.s0 ss where ss.panel=d.panel) as np,h.reason
        from b left join o.s5 d using(key) left join o.panels pn using(panel)
        left join o.s0 s0 on s0.panel=d.panel and s0.node=b.a
        left join o.s0 s1 on s1.panel=d.panel and s1.node=b.b
        left join o.holds h using(key) order by b.key""")
def compile_private(base,geo,owner,out):
    mod,n=support(base);gh,desc=mod.qualify(n,geo);owner=Path(owner)
    m=json.loads((owner/'BUILD.json').read_bytes())
    need(m['geometry_sha256']==gh and m['artifacts']==mod.inventory(owner) and m['layout'] in ('a','b'),'owner edition')
    layout=m['layout'];A=layout=='a';reader=n.support('h26')
    pages=collections.defaultdict(list);shared=collections.defaultdict(dict);clash=set();preheld={}
    s0=(owner/'S0.body').read_bytes();s5=(owner/'S5.body').read_bytes();cache={}
    with contextlib.closing(sqlite3.connect(ro(geo),uri=True)) as db:
        for key,p,q,a,b,ax,ay,bx,by,tx,ty,ux,uy,panel,f5,f0,len0,i0,n0,i1,n1,np,why in setup(db,geo,owner):
            # O25 copy provenance: both oriented homes rather than proximity to an unsigned XY.
            need((ax//50000,ay//50000)==(tx,ty) and (bx//50000,by//50000)==(ux,uy) and p!=q and a!=b,'wrong endpoint ownership')
            if why:need(panel is None,'held AND emitted');preheld[key]=why;continue
            need(panel is not None,'owner without disposition')
            if panel not in cache:cache[panel]=reader.xy_section(s0[f0:f0+len0],np,False)
            k0,k1,l=struct.unpack_from('<HHI',s5,f5);need((k0,k1,n0,n1)==(i0,i1,a,b),'stale O27 binding')
            x=cache[panel][k0];y=cache[panel][k1]
            need((x,y)==((n.e5(ax),n.e5(ay)),(n.e5(bx),n.e5(by))) and x!=y and n.length(x,y)==l,'byte/source discrepancy')
            for parcel,other,local_side in ((p,q,0),(q,p,1)):
                rec=(key,other,a,b,x,y,l,local_side);pages[parcel].append(rec)
                for i,(node,pt) in enumerate(((a,x),(b,y))):
                    domain=(parcel,i!=local_side)
                    old=shared[domain].setdefault(pt,node)
                    if old!=node:clash.add((domain,pt))
    del cache,shared
    held=preheld
    for parcel,rows in pages.items():
        for key,other,a,b,x,y,l,ls in rows:
            if ((parcel,ls!=0),x) in clash or ((parcel,ls!=1),y) in clash:
                held[key]='AMBIGUOUS_TYPED_ID_AT_XY_IN_SAME_BOUNDARY_SECTION'
    con=sqlite3.connect(out);con.executescript(SCHEMA)
    try:
        meta={'schema':'omega028/typed-boundary-fields/1','scope':'LAB_FIELD_RANGES_ONLY_NOT_MP0','geometry':gh,'layout':layout,'owner_build':fp(owner/'BUILD.json'),'profile':desc['profile'],'route_permissions':'0','stock_transitions':'0'}
        con.executemany('insert into meta values(?,?)',sorted(meta.items()))
        con.executemany('insert into held values(?,?)',sorted(held.items()))
        for parcel,rows in sorted(pages.items()):
            rows=sorted((v for v in rows if v[0] not in held),key=lambda x:x[0],reverse=not A)
            if not rows:continue
            local=set();foreign=set()
            for _,_,a,b,x,y,_,ls in rows:
                (local if ls==0 else foreign).add(x);(local if ls==1 else foreign).add(y)
            local=sorted(local);foreign=sorted(foreign,reverse=not A)
            need(max(len(local),len(foreign))<=65535 and len(rows)<=4096,'unqualified section capacity')
            li={v:i for i,v in enumerate(local)};fi={v:i for i,v in enumerate(foreign)}
            body=bytearray();types=bytearray()
            for k,(key,peer,a,b,x,y,l,ls) in enumerate(rows):
                u,v=((li[x],fi[y]) if ls==0 else (fi[x],li[y]))
                body+=struct.pack('<HHI',u,v,l)
                # Only the known type bits: a partial value paired with fixed mask 0x3000.
                types+=struct.pack('<H',0x2000 if ls==0 else 0x1000)
                con.execute('insert into links values(?,?,?,?,?,?)',(parcel,k,key,peer,a,b))
            con.execute('insert into pages values(?,?,?,?,?,?,?)',(parcel,len(local),len(foreign),xy(local,False,4096),xy(foreign,True,4096),body,types))
        con.commit()
    finally:con.close()
def verify(base,geo,out,owner=None):
    mod,n=support(base);gh,desc=mod.qualify(n,geo);r=n.support('h26')
    totals=collections.Counter();sig=hashlib.sha256();hfields=hashlib.sha256()
    with contextlib.closing(sqlite3.connect(ro(out),uri=True)) as db:
        from scale_read_027 import rq,rdmetric
        meta=dict(db.execute('select * from meta'))
        need(meta['schema']=='omega028/typed-boundary-fields/1' and meta['layout'] in ('a','b') and meta['scope']=='LAB_FIELD_RANGES_ONLY_NOT_MP0' and meta['stock_transitions']==meta['route_permissions']=='0' and meta['geometry']==gh and meta['profile']==desc['profile'],'wrong geometry or promoted status')
        if owner is not None:
            owner=Path(owner);om=json.loads((owner/'BUILD.json').read_bytes())
            need(om['geometry_sha256']==gh and om['layout']==meta['layout'] and om['artifacts']==mod.inventory(owner) and fp(owner/'BUILD.json')==meta['owner_build'],'foreign owner generation')
        db.execute('attach database ? as g',(ro(geo),));expected={};domain_ids=collections.defaultdict(dict);domain_bad=set();individual={}
        for row in db.execute(QUERY):
            key,p,q,a,b,ax,ay,bx,by,tx,ty,ux,uy=row
            need((ax//50000,ay//50000,bx//50000,by//50000)==(tx,ty,ux,uy),'non-endpoint parcel')
            x,y=(rq(ax),rq(ay)),(rq(bx),rq(by))
            expected[key]=(p,q,a,b,x,y)
            if x==y:individual[key]='E5_COLLAPSED_PRESERVE_DISTINCT_SOURCE_ENDPOINTS';continue
            for domain,pt,nid in (((p,False),x,a),((p,True),y,b),((q,False),y,b),((q,True),x,a)):
                if domain_ids[domain].setdefault(pt,nid)!=nid:domain_bad.add((domain,pt))
        for key,(p,q,a,b,x,y) in expected.items():
            if key not in individual and any(t in domain_bad for t in (((p,False),x),((p,True),y),((q,False),y),((q,True),x))):
                individual[key]='AMBIGUOUS_TYPED_ID_AT_XY_IN_SAME_BOUNDARY_SECTION'
        holds=dict(db.execute('select * from held'));need(holds==individual,'omission or unqualified hold');seen={}
        for p,n0,n2,local,foreign,b5,typeb in db.execute('select * from pages order by parcel'):
            L=r.xy_section(local,n0,False);F=r.xy_section(foreign,n2,True);need(len(set(L))==len(L) and len(set(F))==len(F),'duplicate untyped local/foreign XY')
            rows=list(db.execute('select slot,key,other,a,b from links where parcel=? order by slot',(p,)))
            need([row[1] for row in rows]==sorted([row[1] for row in rows],reverse=meta['layout']=='b'),'declared edition vs slot order')
            need(len(b5)==8*len(rows) and len(typeb)==2*len(rows),'physical extent')
            used0={};used2={};totals.update(pages=1,s0_points=n0,s2_points=n2,s0_bytes=len(local),s2_bytes=len(foreign),physical_projections=len(rows))
            for i,(slot,key,peer,a,b) in enumerate(rows):
                u,v,l=struct.unpack_from('<HHI',b5,8*i);f=struct.unpack_from('<H',typeb,2*i)[0]
                need(slot==i and f in (4096,8192) and key not in holds,'slot/type')
                P,Q,a0,b0,x,y=expected[key];need((a,b)==(a0,b0) and {p,peer}=={P,Q} and p!=peer,'unowned placement')
                if f==4096:need(p==Q and u<n2 and v<n0 and (F[u],L[v])==(x,y),'incorrect foreign/local transition');i0,i2,nod0,nod2=v,u,b,a
                else:need(p==P and u<n0 and v<n2 and (L[u],F[v])==(x,y),'incorrect local/foreign transition');i0,i2,nod0,nod2=u,v,a,b
                need(used0.setdefault(i0,nod0)==nod0 and used2.setdefault(i2,nod2)==nod2,'XY conflates source identity')
                need(l==rdmetric(x,y),'metric mismatch')
                value=seen.setdefault(key,[]);value.append((p,peer,f,l));need(len(value)<=2,'unexpected extra copy')
            need(len(used0)==n0 and len(used2)==n2,'orphan physical point')
            for value in (local,foreign,b5,typeb):hfields.update(bytes.fromhex(sha(value)))
        need(seen.keys()|holds.keys()==expected.keys() and not seen.keys()&holds.keys(),'unaccounted boundary relation')
        for key,v in sorted(seen.items()):
            p,q,a,b,x,y=expected[key];need(len(v)==2 and {(r[0],r[1],r[2]) for r in v}=={(p,q,8192),(q,p,4096)} and v[0][3]==v[1][3],'missing reciprocal geometric evidence')
            sig.update((json.dumps([key,p,q,a,b,x,y,v[0][3]],separators=(',',':'))+'\n').encode())
        for key,why in sorted(holds.items()):sig.update((json.dumps([key,why],separators=(',',':'))+'\n').encode())
        return {**meta,**totals,'sqlite_sha256':fp(out),'logical_evidence_digest':sig.hexdigest(),'physical_field_digest':hfields.hexdigest(),'original_copy_occurrences':len(expected),'typed_reciprocal_geometry_pairs':len(seen),'held_pairs':dict(collections.Counter(holds.values())),'complete_mp0':False,'native_transitions':0,'new_road_permissions':0}
def build(base,geo,owner,out):
    out=Path(out);need(out.name.endswith('.NON_DRIVABLE.sqlite') and not out.exists(),'fresh .NON_DRIVABLE.sqlite destination required')
    with tempfile.TemporaryDirectory(dir=out.parent) as d:
        f=Path(d)/'partial';compile_private(base,geo,owner,f);res=verify(base,geo,f,owner);os.link(f,out)
    return res
if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);sub=ap.add_subparsers(dest='act',required=True)
    b=sub.add_parser('build');b.add_argument('base');b.add_argument('geo');b.add_argument('owner');b.add_argument('out')
    v=sub.add_parser('verify');v.add_argument('base');v.add_argument('geo');v.add_argument('out');v.add_argument('--expected-owner')
    a=ap.parse_args();print(js(build(a.base,a.geo,a.owner,a.out) if a.act=='build' else verify(a.base,a.geo,a.out,a.expected_owner)).decode(),end='')
