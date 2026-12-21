"""Independent readback: decode emitted bytes, check source identity and complete typed arms."""
import contextlib, collections, json, math, sqlite3, struct
from pathlib import Path
from urllib.parse import quote
from scale_fields_027 import core, qualify, inventory, FILES, STATUS, must, readonly
def rq(n):
    # Signed integer, nearest E5, ties to even; independent from field writer.
    return round(n/100)
def rdmetric(a,b):
    lat=(a[1]+b[1])//2
    x=(a[0]-b[0])*6378137.0*math.cos(math.radians(lat/100000))
    y=(a[1]-b[1])*6356752.3
    return int(math.floor(math.radians(math.sqrt(x*x+y*y)/100000)*3937/1200+.5))
def read(base,geo,directory):
    d=Path(directory);must(d.is_dir() and d.name.endswith('.NON_DRIVABLE') and not d.is_symlink(),'not a lab edition')
    must({p.name for p in d.iterdir()}==set(FILES)|{'BUILD.json'} and all(not p.is_symlink() and p.is_file() for p in d.iterdir()),'inventory shape')
    m=json.loads((d/'BUILD.json').read_bytes());n=core(base);fp,expected=qualify(n,geo)
    must(m['schema']=='omega027/physical-fields/1' and m['status']==STATUS and m['layout'] in ('a','b') and m['native_permissions']==0 and m['drivable'] is False and m['mp0_emitted'] is False and m['release']=='BLOCKER 001 / NO_GO','disposition mismatch')
    must(m['geometry_sha256']==fp and m['source_sha256']==expected['source_sha256'] and m['profile']==expected['profile'] and m['logical_geometry_sha256']==expected['geometry_sha256'] and inventory(d)==m['artifacts'],'receipt differs from exact source/edition')
    with contextlib.closing(readonly(d/'slots.sqlite')) as con,contextlib.ExitStack() as stack:
        con.execute('attach database ? as g',('file:'+quote(str(Path(geo).resolve()),safe='/')+'?mode=ro&immutable=1',))
        con.create_function('rq',1,rq,deterministic=True)
        def cnt(sql):return con.execute(sql).fetchone()[0]
        def zero(sql,msg):must(cnt(sql)==0,msg)
        ct={k:cnt('select count(*) from '+k) for k in ('panels','s0','s5','holds','seam_occurrences')}
        must(ct==m['counts'] and ct['s5']+ct['holds']==cnt('select count(*) from g.segments'),'emitted + held partition count')
        zero('select count(*) from s5 e left join g.segments s using(key) where s.key is null or (e.a,e.b,e.way)!=(s.a,s.b,s.way_id)','unknown or rewritten source edge')
        zero('select count(*) from s5 join holds using(key)','duplicate held/emitted')
        for k,reason,w,a,b,ax,ay,bx,by,gkey,gw,ga,gb,gax,gay,gbx,gby in con.execute('select h.*,s.key,s.way_id,s.a,s.b,s.ax,s.ay,s.bx,s.by from holds h left join g.segments s using(key)'):
            must((k,w,a,b,ax,ay,bx,by)==(gkey,gw,ga,gb,gax,gay,gbx,gby),'held source identity')
            p=rq(ax),rq(ay);z=rq(bx),rq(by)
            if p==z:must(reason=='E5_COLLAPSED_PRESERVE_DISTINCT_SOURCE_ENDPOINTS','collapse classification')
            else:
                try:n.length(p,z)
                except ValueError as e:must(reason=='METRIC_HELD:'+str(e),'hold metric mismatch')
                else:raise ValueError('eligible segment held')
        hc=dict(con.execute('select reason,count(*) from holds group by 1'));must(hc==m['hold_reasons'],'hold ledger')
        maxerr=con.execute('select max(max(abs(ax-100*rq(ax)),abs(ay-100*rq(ay)),abs(bx-100*rq(bx)),abs(by-100*rq(by)))) from g.segments').fetchone()[0]
        must(maxerr==m['max_axis_rounding_error_e7'] and maxerr<=50,'quantization bound mismatch')
        zero('select count(*) from s0 e left join g.points p on p.id=e.node where p.id is null or (e.x,e.y)!=(rq(p.x),rq(p.y))','S0/source coordinate')
        zero('select count(*) from (select panel from s0 union select panel from s5 union select panel from s4_holds) k left join panels p using(panel) where p.panel is null','orphan panel row')
        must(ct['seam_occurrences']==cnt('select count(*) from g.physical where copy=1'),'replica completeness')
        zero("""select count(*) from seam_occurrences c left join g.physical p on (p.parcel,p.slot)=(c.parcel,c.neutral_slot) left join s5 e on e.key=c.key where p.key is null or p.key!=c.key or p.copy!=1 or (c.owner_panel,c.owner_slot) is not (e.panel,e.slot) or c.disposition!=case when e.panel is null then 'OWNER_HELD' else 'REFERENCE_TO_OWNER_ONLY' end""",'neutral replica identity')
        deg=dict(con.execute('select node,count(*) from (select a node from g.segments union all select b from g.segments) group by node'))
        collisions=set(con.execute('select rq(x),rq(y) from g.points group by 1,2 having count(*)>1'))
        f=[stack.enter_context((d/k).open('rb')) for k in FILES[:3]];starts=[0,0,0];tot=[0,0,0];hcount=collections.Counter();decimals=0
        for ix,panel in enumerate(con.execute('select * from panels order by panel')):
            no,*sp=panel;must(no==ix,'panel enumeration')
            raw=[]
            for i in range(3):
                off,size=sp[2*i:2*i+2];must(starts[i]==off and 0<=size<=100000,'panel window range')
                buf=f[i].read(size);must(len(buf)==size,'short field body');raw.append(buf);starts[i]+=size
            sr=list(con.execute('select slot,node,x,y from s0 where panel=? order by slot',(no,)));pt,_=n.support('reader').s0(raw[0],len(sr))
            must(pt==sorted(set(pt)) and all(j==i and pt[i]==(x,y) for i,(j,node,x,y) in enumerate(sr)),'S0 physical mismatch')
            inc=collections.defaultdict(dict)
            graph=list(con.execute('select slot,key,a,b from s5 where panel=? order by slot',(no,)))
            fields=list(struct.iter_unpack('<HHI',raw[2]));must(len(graph)==len(fields) and 1<=len(graph)<=1023,'S5 extent')
            for j,((ixs,k,a,b),(u,v,l)) in enumerate(zip(graph,fields)):
                must(ixs==j and u!=v and max(u,v)<len(pt) and (sr[u][1],sr[v][1])==(a,b) and 2<=l<=812459 and rdmetric(pt[u],pt[v])==l,'S5 coordinate/metric/typed identity')
                if (tot[1]+j)%257==0:must(n.support('decimal').independent(pt[u],pt[v])==l,'sampled Decimal metric');decimals+=1
                inc[u][j]=0;inc[v][j]=1
            expected_heads={};missing=dict(con.execute('select slot,reason from s4_holds where panel=?',(no,)))
            for j,(_,node,x,y) in enumerate(sr):
                adj=inc[j];degree=len(adj);must(degree>0,'unreferenced S0 coordinate')
                reason=('E5_SHARED_BY_DISTINCT_TYPED_NODES' if (x,y) in collisions else 'INCIDENCE_OUTSIDE_EMITTED_PANEL' if degree!=deg[node] else 'ARITY_OUTSIDE_CONFIRMED_1_2' if degree>2 else None)
                if reason:must(missing.pop(j,None)==reason,'unsafe S4 omission/account');hcount[reason]+=1
                else:expected_heads[j]=adj;hcount['emitted']+=1
            must(not missing,'orphan S4 hold')
            at=0;seen=-1
            while at<len(raw[1]):
                j,h=struct.unpack_from('<HB',raw[1],at);at+=3;degree=h&15
                must(j>seen and degree in (1,2) and h>>4<2**degree and j in expected_heads,'S4 order/head')
                arms=struct.unpack_from('<'+'H'*degree,raw[1],at);at+=degree*2;seen=j
                must(len(set(arms))==degree and {e:(h>>(4+i))&1 for i,e in enumerate(arms)}==expected_heads.pop(j),'S4 arm extent/orientation')
            must(not expected_heads,'missing provable head')
            tot[0]+=len(pt);tot[1]+=len(graph)
        must(all(fh.read(1)==b'' for fh in f) and tot[:2]==[ct['s0'],ct['s5']] and dict(hcount)==m['s4'],'unread bytes or receipt coverage')
        return dict(profile=m['profile'],layout=m['layout'],geometry_sha256=fp,counts=ct,s4=dict(hcount),independent_decimal_samples=decimals,drivable=False,mp0_emitted=False)
