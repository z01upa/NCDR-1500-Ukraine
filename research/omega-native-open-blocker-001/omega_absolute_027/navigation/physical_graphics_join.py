"""Join two physically decoded S0/S5 editions to FEA type-20 records; independent of neutral geometry."""
import argparse,collections,hashlib,json,sqlite3,struct,sys,tempfile
from contextlib import closing
from pathlib import Path
from view_027 import digest,require
def points(raw):
    i=0;pts=[]
    while i<len(raw):
        require(i+10<=len(raw),'short S0 run')
        n,x,y=struct.unpack_from('<Hii',raw,i);i+=10;pts.append((x,y))
        require(i+4*n<=len(raw),'short S0 deltas')
        for dx,dy in struct.iter_unpack('<Hh',raw[i:i+4*n]):
            x+=dx;y+=dy;pts.append((x,y))
        i+=4*n
    require(sorted(set(pts))==pts,'repeated or unordered S0 coordinates')
    return pts
def field_rows(path,db):
    with (path/'S0.body').open('rb') as s0,(path/'S5.body').open('rb') as s5:
        for panel,o0,n0,o5,n5 in db.execute('select panel,s0off,s0size,s5off,s5size from panels order by panel'):
            require(o0==s0.tell() and o5==s5.tell() and n5%8==0,'gaps or misaligned S5')
            pp=points(s0.read(n0));bp=s5.read(n5)
            require(len(bp)==n5 and len(pp)==db.execute('select count(*) from s0 where panel=?',(panel,)).fetchone()[0],'short panel or excess coordinates')
            nodes=list(db.execute('select slot,node,x,y from s0 where panel=? order by slot',(panel,)))
            keys=db.execute('select slot,key,a,b from s5 where panel=? order by slot',(panel,))
            require(all((j,pp[j])==(r[0],tuple(r[2:])) for j,r in enumerate(nodes)),'S0 catalog vs bytes')
            for j,((a,b,metric),(k,key,na,nb)) in enumerate(zip(struct.iter_unpack('<HHI',bp),keys,strict=True)):
                require(k==j and a!=b and a<len(pp) and b<len(pp) and (na,nb)==(nodes[a][1],nodes[b][1]) and metric>=2,'physical slot/key drift')
                yield key,panel,j,*pp[a],*pp[b],metric
        if s0.read(1) or s5.read(1):raise ValueError('extra unassigned physical panel bytes')
def join(base,cells,paths,lookup):
    prev=Path(base)/'research/omega-native-open-blocker-001/omega_absolute_026/navigation';sys.path.insert(0,str(prev))
    from read_strokes import cells as records,content
    cells=Path(cells);wire=cells/'TYPE20.NON_DRIVABLE.labparts';m=json.loads((cells/'manifest.json').read_bytes())
    require(all(digest(cells/k)==h for k,h in m['files'].items()),'unchecked FEA payload')
    lookup=Path(lookup);require(not lookup.exists(),'fresh private output required');records_out={}
    loc=sqlite3.connect(lookup)
    try:
        loc.execute('create table strokes(key text primary key,cell int not null,ordinal int not null,x int,y int,u int,v int,pa int,sa int,pb int,sb int,metric int,unique(cell,ordinal)) without rowid')
        def decoded():
            for (c,i,s),(co,j,k) in zip(records(wire,m),content(cells/'bindings.jsonl'),strict=True):
                require((c,i)==(co,j),'FEA binding ordinal mismatch')
                yield k,c,i,*s
        loc.executemany('insert into strokes(key,cell,ordinal,x,y,u,v) values(?,?,?,?,?,?,?)',decoded())
        for count,fd in enumerate(map(Path,paths)):
            p=json.loads((fd/'BUILD.json').read_bytes());letter='ab'[count]
            require(p['layout']==letter and p['geometry_sha256']==m['geometry_sha256'] and p['profile']==m['profile'] and p['source_sha256']==m['source_sha256'] and p['native_permissions']==0 and not p['mp0_emitted'],'mixed graphic/profile/field generation')
            require(all(digest(fd/k)==p['artifacts'][k]['sha256'] for k in ('slots.sqlite','S0.body','S5.body')),'unchecked physical inputs')
            with closing(sqlite3.connect((fd/'slots.sqlite').resolve().as_uri()+'?mode=ro&immutable=1',uri=True)) as d:
                c=collections.Counter()
                for key,panel,j,x,y,u,v,metric in field_rows(fd,d):
                    sql=f'update strokes set p{letter}=?,s{letter}=?,metric=? where key=? and x=? and y=? and u=? and v=? and p{letter} is null and (metric is null or metric=?)'
                    n=loc.execute(sql,(panel,j,metric,key,x,y,u,v,metric)).rowcount
                    require(n==1,'absent or different corresponding FEA stroke or direction')
                    c['oriented_physical_joins']+=1
                for k,why in d.execute('select key,reason from holds'):
                    yes=loc.execute('select 1 from strokes where key=?',(k,)).fetchone()
                    if why.startswith('E5_COLLAPSED'):require(not yes,'collapsed physical road has stroke')
                    elif not yes:raise ValueError('expected non-collapsed visual geometry')
                    c['fea_only_no_physical_metric' if yes else 'held_both']+=1
                records_out[letter]=dict(c,build_sha256=digest(fd/'BUILD.json'))
        require(loc.execute('select count(*) from strokes where (pa is null)!=(pb is null)').fetchone()[0]==0,'physical editions disagree on held set')
        n,moved,graphics=loc.execute('select count(pa),sum(pa!=pb or sa!=sb),count(*) from strokes').fetchone()
        require(graphics==m['wire_records'] and n==records_out['a']['oriented_physical_joins'] and n==records_out['b']['oriented_physical_joins'] and moved>0,'no physical edition comparison')
        dig=hashlib.sha256()
        for row in loc.execute('select key,x,y,u,v,metric from strokes where pa is not null order by key'):
            dig.update((json.dumps(row,separators=(',',':'))+'\n').encode())
        loc.commit()
    except BaseException:
        loc.close();lookup.unlink(missing_ok=True);raise
    finally:loc.close()
    return dict(schema='o27/physical-graphics-join/1',profile=m['profile'],fields=records_out,fea_records=graphics,changed_physical_slots=moved,logical_oriented_geometry_sha256=dig.hexdigest(),private_lookup_sha256=digest(lookup),wire_sha256=digest(wire),source_geometry_sha256=m['geometry_sha256'],scope='Every retained detached S5 points to two physically decoded S0 positions. Both editions match the directed type-20 bytes and trusted identity sidecars. No complete FEA, MP0, permissions or native consumer.',native_atlas=False,permissions_added=0)
if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('base');a.add_argument('cells');a.add_argument('A');a.add_argument('B');a.add_argument('new_private_lookup');q=a.parse_args();print(json.dumps(join(q.base,q.cells,[q.A,q.B],q.new_private_lookup),indent=2,sort_keys=True))
