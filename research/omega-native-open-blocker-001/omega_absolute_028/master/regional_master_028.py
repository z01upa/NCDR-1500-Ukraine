"""Recompile & independently decode 028 bounded interparcel physical field streams, not travel permissions."""
import argparse,collections,contextlib,hashlib,json,os,sqlite3,struct,subprocess,sys,time
from pathlib import Path
from factory_028 import check,sh,digest,enc,scale,measured,import_reader,S,P
def conn(path):return sqlite3.connect(path.resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
def recheck(base,g,path):
    """Source identity from exact Q25 qualified geometry, geometry+mask via separate binary reader."""
    gp=sh(g);read=import_reader(base);book=json.loads((base/P/'omega_absolute_025/geometry/REGIONAL-BUILD-RECEIPTS.json').read_bytes())
    profile=next((p for p,v in book.items() if any(x['sqlite_sha256']==gp for x in v['runs'])),None)
    check(profile,'unqualified or changed geographic input')
    with contextlib.closing(conn(g)) as src,contextlib.closing(conn(path)) as out:
        m=dict(out.execute('select * from meta'));check((m['profile'],m['geometry'],m['scope'],m['stock_transitions'],m['route_permissions'])==(profile,gp,'LAB_FIELD_RANGES_ONLY_NOT_MP0','0','0'),'wrong edition/scope')
        src.execute('create temp table boundary(k text primary key) without rowid');src.execute('insert into boundary select key from physical where copy=1')
        source={}
        for k,h,t,aa,bb,ax,ay,bx,by in src.execute('select s.key,h.parcel,t.parcel,s.a,s.b,i.x,i.y,j.x,j.y from boundary k join segments s on k.k=s.key join physical h on h.key=k.k and h.copy=0 join physical t on t.key=k.k and t.copy=1 join points i on i.id=s.a join points j on j.id=s.b'):
            check(k not in source and h!=t,'nonunique source boundary');source[k]=(h,t,aa,bb,(scale(ax),scale(ay)),(scale(bx),scale(by)))
        held=dict(out.execute('select key,why from held'));allowed={'AMBIGUOUS_TYPED_ID_AT_XY_IN_SAME_BOUNDARY_SECTION','E5_ZERO_LENGTH','E5_COLLAPSE','E5_DEGENERATE','E5_COLLAPSED_DISTINCT_SOURCE_NODES'}
        ok={};geocount=0;pts0=pts2=0
        for page,n0,n2,a,b,s,t in out.execute('select * from pages order by parcel'):
            c0=read.xy_section(a,n0,False);c2=read.xy_section(b,n2,True);pts0+=n0;pts2+=n2
            links=list(out.execute('select slot,key,other,a,b from links where parcel=? order by slot',(page,)))
            check(len(s)==len(links)*8 and len(t)==len(links)*2,'binary span differs from links')
            for i,(order,k,peer,na,nb) in enumerate(links):
                h,u,aa,bb,C,D=source[k];check(order==i and (h,u) in ((page,peer),(peer,page)) and (na,nb)==(aa,bb) and k not in held,'source identity mismatch')
                aidx,bidx,length=struct.unpack_from('<HHI',s,i*8);mask=struct.unpack_from('<H',t,i*2)[0];check(mask==(8192 if page==h else 4096),'incorrect typed end')
                ca=(c0 if h==page else c2)[aidx];cb=(c2 if h==page else c0)[bidx]
                check((ca,cb)==(C,D) and ca!=cb and length==measured(ca,cb),'wire geometry or metric differs from source')
                entry=ok.setdefault(k,set());check(page not in entry,'repeated projection');entry.add(page);geocount+=1
        check(set(source)==set(ok)|set(held) and not set(ok)&set(held) and all(pages==set(source[k][:2]) for k,pages in ok.items()),'unaccounted/missing reciprocal source end')
        check(geocount==out.execute('select count(*) from links').fetchone()[0],'unowned physical links')
        h=hashlib.sha256()
        for k in sorted(source):h.update(enc([k,*source[k],held.get(k)]))
        return dict(profile=profile,geometry_sha256=gp,edition_sha256=sh(path),logical_fingerprint=h.hexdigest(),reciprocal_geometric_pairs=len(ok),physical_projections=geocount,s0_points=pts0,s2_points=pts2,
                    source_copy_occurrences=len(source),held_reasons=dict(collections.Counter(held.values())),source_to_wire_checks=geocount*2,
                    native_transitions=0,complete_dated_mp0=False,native_road_permissions=0)
def run(base,profile,geo,owner_a,owner_b,out):
    check(not out.exists() and out.name.endswith('.NON_DRIVABLE'),'fresh private region workspace');out.mkdir()
    parts={}
    for l,own in [('a',owner_a),('b',owner_b)]:
        dest=out/(l+'.NON_DRIVABLE.sqlite')
        with (out/(l+'.json')).open('xb') as f,(out/(l+'.stderr')).open('xb') as e:
            t=time.monotonic();p=subprocess.Popen([sys.executable,'-B',str(S/'mp0/seam_fields_028.py'),'build',str(base),str(geo),str(own),str(dest)],stdout=f,stderr=e)
            _,status,usage=os.wait4(p.pid,0);p.returncode=os.waitstatus_to_exitcode(status)
        check(p.returncode==0,(out/(l+'.stderr')).read_text()[-650:]);elapsed=time.monotonic()-t
        v=recheck(base,geo,dest);v.update(build_seconds=round(elapsed,3),build_peak_process_rss_kib_linux=usage.ru_maxrss,sqlite_bytes=dest.stat().st_size);parts[l]=v
    a,b=parts.values()
    check(a['edition_sha256']!=b['edition_sha256'] and a['logical_fingerprint']==b['logical_fingerprint'] and a['held_reasons']==b['held_reasons'],'A/B mismatch')
    res={'clean_pair':parts,'profile_name':profile,'audit_scope':'field projections from exact source typed nodes, not complete MP0 pages or an edge crossing permission'};(out/'master.json').write_bytes(enc(res));return res
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('repo',type=Path);p.add_argument('profile');p.add_argument('geometry',type=Path);p.add_argument('owner_a',type=Path);p.add_argument('owner_b',type=Path);p.add_argument('new_output',type=Path);a=p.parse_args()
    print(json.dumps(run(a.repo,a.profile,a.geometry,a.owner_a,a.owner_b,a.new_output),sort_keys=True))
