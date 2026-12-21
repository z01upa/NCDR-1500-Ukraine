"""OMEGA 029: city-specific physical search over the pinned dated fields, including disjoint multi-city domains."""
import argparse,collections,contextlib,hashlib,json,os,re,sqlite3,struct,sys,tempfile,unicodedata
from pathlib import Path
D='research/omega-native-open-blocker-001'
def need(x,s):
    if not x:raise ValueError(s)
def pin(p):
    with open(p,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def js(o):return json.dumps(o,ensure_ascii=False,separators=(',',':'),sort_keys=True)
def deps(base):
    sys.path.insert(0,str(base/D/'omega_absolute_028/resources'));import search028 as s,regional028 as reg
    return s,reg
def citysets(profile):
    return ['dnipro','kharkiv','kryvyi-rih','pisochyn'] if profile=='multiregion-windows' else [profile]
def qualify(base,geo,field,borders,profile):
    from osgeo import ogr
    from boundaries029 import NAT
    s,reg=deps(base);receipt=json.loads((base/D/'omega_absolute_025/geometry/REGIONAL-BUILD-RECEIPTS.json').read_text());gh=pin(geo)
    need(gh==receipt[profile]['runs'][0]['sqlite_sha256'],'different geometry generation');f=reg.fields(base,geo,field);need(f['profile']==profile,'different field profile')
    need(pin(borders/'boundaries.json')=='ee662bc0d3f7cd8a5a8baefd71047b5bb38dd497077bc340125b35d0efe66ca0','unknown boundary provenance receipt');bm=json.loads((borders/'boundaries.json').read_bytes());need(bm['source']==NAT and pin(borders/'borders.geojson')==bm['geometry_sha256'],'boundary provenance')
    features=json.loads((borders/'borders.geojson').read_bytes())['features'];lookup={(x['properties'].get('@id'),x['properties'].get('@version')):x for x in features if x['properties'].get('@type')=='relation'}
    pools={};owners={};reject=collections.Counter(); requested=citysets(profile)
    for city in requested:
        if city not in bm['admitted']:continue
        row=bm['admitted'][city];rings=[]
        for role in ('settlement','municipality'):
            meta=row[role];z=lookup[(meta['id'],meta['version'])];prop=z['properties']
            need(prop['name']==meta['name'] and (prop.get('place') in ('city','town','village') if role=='settlement' else prop.get('boundary')=='administrative' and prop.get('admin_level')=='7'),'role conflict')
            g=ogr.CreateGeometryFromJson(js(z['geometry']));need(g and g.IsValid(),'invalid area');e=g.Boundary()
            rings.append((g,g.CreatePreparedGeometry(),e,e.CreatePreparedGeometry(),g.GetEnvelope()))
        pools[city]=rings;owners[city]=row
    need(pools,'no qualified settlement and municipality polygon pair')
    per=collections.defaultdict(list);invalid=set()
    with contextlib.closing(reg.rb(geo)) as db:
        for wid,source,raw in db.execute("select id,name,tags from ways where name!='' order by id"):
            tags=json.loads(raw);en=tags.get('name:en');seg=list(db.execute('select ordinal,a,b,ax,ay,bx,by from segments where way_id=? order by ordinal',(wid,)))
            if not seg:reject['no_segments']+=1;continue
            need(all(row[0]==i and (not i or seg[i-1][2:3]+seg[i-1][5:7]==row[1:2]+row[3:5]) for i,row in enumerate(seg)),'broken way chain')
            pts=[seg[0][3:5]]+[r[5:7] for r in seg];g=ogr.Geometry(ogr.wkbLineString)
            for x,y in pts:g.AddPoint_2D(x/1e7,y/1e7)
            env=g.GetEnvelope();candidates=[]
            for city,rings in pools.items():
                if all(b[0]<=env[0]<=env[1]<=b[1] and b[2]<=env[2]<=env[3]<=b[3] and prep.Contains(g) and not ep.Intersects(g) for _,prep,_,ep,b in rings):
                    candidates.append(city)
            if len(candidates)!=1:reject['outside_or_ambiguous_owners']+=1;continue
            owner=candidates[0];k=owner,source
            if source!=tags.get('name') or not en or len(en)>36 or not re.fullmatch(r'[A-Za-z0-9]+(?: [A-Za-z0-9]+)*',en):
                invalid.add(k);reject['unsupported_or_missing_explicit_alias']+=1;continue
            per[k].append((wid,en,[seg[0][1]]+[r[2] for r in seg]))
    admiss={};wires=collections.defaultdict(list)
    for k,rows in sorted(per.items()):
        if k in invalid:reject['incomplete_alias_cohort']+=len(rows);continue
        words={en.upper() for _,en,_ in rows}
        if len(words)!=1:reject['conflicting_alias']+=len(rows);continue
        heads={};parent={wid:wid for wid,_,_ in rows}
        def root(i):
            while i!=parent[i]:parent[i]=parent[parent[i]];i=parent[i]
            return i
        for wid,_,nodes in rows:
            for node in nodes:
                if node in heads:parent[root(wid)]=root(heads[node])
                else:heads[node]=wid
        if len({root(w) for w,_,_ in rows})!=1:reject['disconnected_same_name']+=len(rows);continue
        admiss[k]=rows;wires[(k[0],next(iter(words)))].append(k)
    for keys in wires.values():
        if len(keys)>1:
            for k in keys:reject['nonunique_wire_in_owner']+=len(admiss.pop(k))
    with contextlib.closing(reg.rb(field/'slots.sqlite')) as db:
        counts=dict(db.execute('select way,count(*) from s5 group by way'))
        for k,rows in list(admiss.items()):
            if any(counts.get(wid,0)!=len(nodes)-1 for wid,en,nodes in rows):
                reject['incomplete_physical_street']+=len(admiss.pop(k))
        keys=sorted(admiss);citylist=sorted({c for c,n in keys})
        need(citylist,'no admitted road cohort')
        ids={wid:rd for rd,k in enumerate(keys) for wid,_,ns in admiss[k]}; bindings=collections.defaultdict(list);extras={}; ext={}
        with (field/'S5.body').open('rb') as body:
            for panel,offset,sz in db.execute('select panel,s5off,s5size from panels order by panel'):
                vertex={slot:(n,x,y) for slot,n,x,y in db.execute('select slot,node,x,y from s0 where panel=?',(panel,))}
                body.seek(offset);payload=body.read(sz);need(len(payload)==sz,'truncated S5 panel')
                for slot,key,w,a,b in db.execute('select slot,key,way,a,b from s5 where panel=? order by slot',(panel,)):
                    if w not in ids:continue
                    rd=ids[w];u,v,l=struct.unpack_from('<HHI',payload,slot*8);n,x,y=vertex[u];m,X,Y=vertex[v]
                    need((n,m)==(a,b) and l>0,'bad typed S5/S0 or metric')
                    bounds=(min(x,X),min(y,Y),max(x,X),max(y,Y));prev=ext.get(rd,bounds)
                    ext[rd]=tuple(fn(a,b) for a,b,fn in zip(prev,bounds,[min,min,max,max]))
                    bindings[panel].append((slot,rd,key))
        evidence=[];roads={};town={i:owners[c]['name:en'].upper().encode('ascii') for i,c in enumerate(citylist)}
        for rd,(city,source) in enumerate(keys):
            rows=admiss[(city,source)];xmin,ymin,xmax,ymax=ext[rd];c=citylist.index(city);roads[rd]=(c,rows[0][1].upper().encode('ascii'),(xmin,ymin,xmax-xmin,ymax-ymin))
            evidence.append({'author_rd':rd,'city_id':c,'source':source,'ways':[[w,en] for w,en,ns in rows]})
    d={'profile':profile,'geometry_sha256':gh,'fields_sha256':pin(field/'BUILD.json'),'national_source_sha256':NAT,'regional_source_sha256':reg.WINDOW,
      'boundary_manifest_sha256':pin(borders/'boundaries.json'),'boundary_geojson_sha256':bm['geometry_sha256'],'owners':[{'city_key':c,**owners[c]} for c in citylist],
      'absent_requested_domains':sorted(set(requested)-set(citylist)),'hold_way_counts':dict(reject)}
    return d,town,roads,evidence,bindings

def compile(base,geo,field,borders,profile,out,layout):
    s,reg=deps(base);wr,_,_=s.modules(base)
    need(out.name.endswith('.NON_DRIVABLE') and not out.exists() and json.loads((field/'BUILD.json').read_bytes())['layout']==layout,'fresh non-driving output of matching layout required')
    d,town,roads,evidence,bindings=qualify(base,geo,field,borders,profile);stamp=s.sh(js(d).encode())
    bodies=s.quartet(town,roads,wr,layout);bodies['CTY']=(len(town),b''.join(struct.pack('<I30x76s68x',i,t) for i,t in town.items()))
    bodies['RD']=(len(roads),b''.join(struct.pack('<II4i36s',city,0,*bounds,t) for city,t,bounds in roads.values()))
    with tempfile.TemporaryDirectory(dir=out.parent) as t:
        tmp=Path(t)/'new';tmp.mkdir()
        for role,(n,b) in bodies.items():
            raw=s.fence(stamp,layout,b'CITY SEARCH 028')+struct.pack('<HII',s.ROLES[role],n,94+len(b))+b
            (tmp/s.name(role)).write_bytes(raw if role=='RD' else wr.wrap_zip1(raw))
        with (tmp/'S7.fragment').open('wb') as f:
            spans=[]
            for panel,rows in sorted(bindings.items()):
                spans.append((panel,f.tell(),len(rows)))
                for slot,rd,key in rows:f.write(struct.pack('<HBI',slot,0,rd))
        (tmp/'S7-spans.json').write_text(js(spans)+'\n');(tmp/'unicode-source.private.json').write_text(js(evidence)+'\n')
        m={'schema':'omega029/multi-owner-street/1','domain':d,'layout':layout,'files':{p.name:pin(p) for p in tmp.iterdir()},'s8':0,'native':False,'release':'BLOCKER 001 / NO_GO','license':'© OpenStreetMap contributors, ODbL 1.0','scope':'six LAB files and detached S7, no whole dated MP0'}
        (tmp/'EDITION.json').write_text(js(m)+'\n');os.rename(tmp,out)
    return {'profile':profile,'layout':layout,'manifest':pin(out/'EDITION.json'),'rd':len(roads),'s7':sum(map(len,bindings.values())),'owners':{v['city_key']:sum(1 for c,_,_ in roads.values() if c==i) for i,v in enumerate(d['owners'])},'held_domains':d['absent_requested_domains'],'checks':'pending independent readback'}
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for n in ('base','geometry','field','borders','out'):p.add_argument(n,type=Path)
    p.add_argument('profile');p.add_argument('layout',choices='ab');a=p.parse_args();print(js(compile(a.base,a.geometry,a.field,a.borders,a.profile,a.out,a.layout)))
