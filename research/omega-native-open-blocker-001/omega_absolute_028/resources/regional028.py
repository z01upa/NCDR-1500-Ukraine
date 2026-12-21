"""New OSM administrative search domains. No H26 owner transferred.
Use distro Python with GDAL/GEOS. Domain proof is the entire ordered source way strictly inside a
valid dated city relation polygon, not centroid or bbox. Only an unambiguous, single connected
street-name cohort and explicitly sourced ASCII name:en may populate the physical name dictionary.
"""
import argparse,collections,contextlib,hashlib,json,os,re,sqlite3,struct,sys,tempfile
from pathlib import Path
from search028 import D,ROLES,fence,name,need,js,sh,hp,modules,quartet
BORDER_SHA='f218f5f1f91fcd9680e09af0c484284e74bfeeac97e3bc163f13c33221e50d44'
SETTLEMENTS={'dnipro':(1017311,110,12617747,11),'kryvyi-rih':(1821193,90,12578206,9)}
CITIES={'dnipro':('Дніпро','Dnipro'),'kryvyi-rih':('Кривий Ріг','Kryvyi Rih')}
NAT='e08b4a8f88711aea8d8c9fa89b4eb161708c79a9290e30a6aee5cf748853a881'
WINDOW='10637d1d2c66cf2f01afc09493dc42e4c4e44341fbaabc51d0d3045885291552'
def rb(path):
    return sqlite3.connect(Path(path).resolve(strict=True).as_uri()+'?mode=ro&immutable=1',uri=True)
def fields(repo,geo,out):
    sys.path.insert(0,str(repo/D/'omega_absolute_027/mp0'));import scale_fields_027 as f
    f.verify(repo,geo,out);m=json.loads((out/'BUILD.json').read_text())
    need(m['source_sha256']==WINDOW and m['geometry_sha256']==hp(geo),'unrelated field build')
    return m
def data(repo,profile,geo,field,boundary,expected):
    from osgeo import ogr
    wr,r,h=modules(repo)
    receipt=json.loads((repo/D/'omega_absolute_025/geometry/REGIONAL-BUILD-RECEIPTS.json').read_text())
    need(hp(geo)==receipt[profile]['runs'][0]['sqlite_sha256'],'unrecognised regional geometry')
    m=fields(repo,geo,field);need(m['profile']==profile,'wrong regional panel set')
    need(hp(boundary)==expected==BORDER_SHA,'unrecognised bound collection')
    uk,en=CITIES[profile];features=json.loads(boundary.read_text())['features'];ci,cv,mi,mv=SETTLEMENTS[profile]
    feature=[f for f in features if f['properties'].get('name')==uk and f['properties'].get('name:en')==en and f['properties'].get('place')=='city' and f['properties'].get('@id')==ci and f['properties'].get('@version')==cv and f['geometry']['type'] in ('Polygon','MultiPolygon')]
    need(len(feature)==1,'author city relation not unique')
    f=feature[0];prop=f['properties']
    need(prop.get('@type')=='relation' and type(prop.get('@id')) is int and type(prop.get('@version')) is int,'no source OSM relation identity')
    municipal=[k for k in features if k['properties'].get('@type')=='relation' and k['properties'].get('@id')==mi and k['properties'].get('@version')==mv and k['properties'].get('boundary')=='administrative' and k['properties'].get('admin_level')=='7']
    need(len(municipal)==1,'unavailable municipality')
    borders=[ogr.CreateGeometryFromJson(json.dumps(doc['geometry'])) for doc in (f,municipal[0])]
    need(all(v and v.IsValid() for v in borders),'invalid distinct settlement or municipality polygon');edges=[v.Boundary() for v in borders]
    per=collections.defaultdict(list);reject=collections.Counter();allids={};coverage=collections.defaultdict(list)
    # No transliteration: retain exact Unicode in the private provenance alongside separate explicit wire aliases.
    with contextlib.closing(rb(geo)) as db:
        for wid,source,raw in db.execute('select id,name,tags from ways where name!="" order by id'):
            tags=json.loads(raw);en_name=tags.get('name:en')
            if source!=tags.get('name') or not en_name or not re.fullmatch(r'[A-Za-z0-9]+(?: [A-Za-z0-9]+)*',en_name) or len(en_name)>36:
                reject['missing_or_unrepresentable_explicit_english_alias']+=1;continue
            seg=list(db.execute('select ordinal,a,b,ax,ay,bx,by from segments where way_id=? order by ordinal',(wid,)))
            if not seg:reject['no_source_segments']+=1;continue
            need(all(row[0]==i and (i==0 or seg[i-1][2]==row[1]) for i,row in enumerate(seg)),'incomplete source way')
            pts=[(seg[0][3],seg[0][4])]+[(row[5],row[6]) for row in seg]
            g=ogr.Geometry(ogr.wkbLineString)
            for x,y in pts:g.AddPoint_2D(x/1e7,y/1e7)
            if not g.IsValid() or not all(b.Contains(g) and e.Disjoint(g) for b,e in zip(borders,edges,strict=True)):
                reject['not_strict_whole_way_in_city']+=1;continue
            nodes=[seg[0][1]]+[row[2] for row in seg];term=en_name.upper()
            per[source].append((wid,en_name,term,nodes));allids[wid]=source
    accepted={};ucs=[]
    for source,records in sorted(per.items()):
        terms={v[2] for v in records}
        if len(terms)!=1:
            reject['different_explicit_english_alias_per_source_name']+=len(records);continue
        ids={v[0] for v in records};parent={i:i for i in ids}
        def root(i):
            while i!=parent[i]:parent[i]=parent[parent[i]];i=parent[i]
            return i
        heads={}
        for wid,_,_,ns in records:
            for n in ns:
                if n in heads:parent[root(wid)]=root(heads[n])
                else:heads[n]=wid
        if len({root(i) for i in ids})!=1:
            reject['same_named_disconnected_cohorts']+=len(records);continue
        term=next(iter(terms));ucs.append((term,source));accepted[source]=records
    ambiguous={term for term,n in collections.Counter(x for x,s in ucs).items() if n!=1}
    for term,s in ucs:
        if term in ambiguous:reject['ambiguous_wire_alias']+=len(accepted.pop(s))
    # Prove every admitted way occurrence has a physical S5; never silently shorten a street.
    valid={wid:(source,en_name,term,len(ns)-1) for source,rr in accepted.items() for wid,en_name,term,ns in rr}
    cnt=collections.Counter()
    with contextlib.closing(rb(field/'slots.sqlite')) as db:
        for w,total in db.execute('select way,count(*) from s5 group by way'):cnt[w]=total
        for source,rr in list(accepted.items()):
            if any(cnt[wid]!=len(ns)-1 for wid,_,_,ns in rr):
                reject['incomplete_physical_street']+=len(accepted.pop(source))
        lex=sorted(accepted);rdof={wid:i for i,s in enumerate(lex) for wid,en,term,ns in accepted[s]}
        roads={};bindings=collections.defaultdict(list);coords=collections.defaultdict(list);s5=(field/'S5.body').read_bytes()
        for p,start,sz in db.execute('select panel,s5off,s5size from panels order by panel'):
            vertex={s:(node,x,y) for s,node,x,y in db.execute('select slot,node,x,y from s0 where panel=?',(p,))}
            for s,k,w,a,b in db.execute('select slot,key,way,a,b from s5 where panel=? order by slot',(p,)):
                if w not in rdof:continue
                need(8*(s+1)<=sz,'bad physical S5 span');u,v,metric=struct.unpack_from('<HHI',s5,start+8*s)
                need(vertex[u][0]==a and vertex[v][0]==b and metric>0,'S5→S0 order')
                rd=rdof[w];bindings[p].append((s,rd,k));coords[rd].extend([vertex[u][1:],vertex[v][1:]])
        for i,s in enumerate(lex):
            x,y=zip(*coords[i]);roads[i]=(0,accepted[s][0][2].encode('ascii'),(min(x),min(y),max(x)-min(x),max(y)-min(y)))
    need(roads and bindings,'insufficient source or physical evidence')
    evidence=[{'author_rd':i,'source':s,'ways':[[wid,en] for wid,en,t,ns in accepted[s]]} for i,s in enumerate(lex)]
    domain={'profile':profile,'source_sha256':NAT,'regional_source_sha256':WINDOW,'geometry_sha256':hp(geo),'fields_sha256':hp(field/'BUILD.json'),
      'boundary_geojson_sha256':expected,'city_relation':prop['@id'],'city_version':prop['@version'],'name':uk,'name:en':en,
      'municipality_relation':mi,'municipality_version':mv,'municipality_admin_level':7,'boundary_type':'settlement area AND level-7 municipality','osm_name_observations_count':len(allids),'hold_way_counts':dict(reject)}
    return wr,r,domain,evidence,roads,bindings
def compile_region(repo,profile,geo,field,boundary,pin,out,layout):
    need(out.name.endswith('.NON_DRIVABLE') and not out.exists(),'private fresh output required')
    need(json.loads((field/'BUILD.json').read_bytes())['layout']==layout,'source physical layout differs')
    wr,r,d,ev,roads,bindings=data(repo,profile,geo,field,boundary,pin)
    m={'schema':'omega028/author-city/1','scope':'complete inert search files, detached S7→027 S5; NOT complete MP0 or an OEM edition',
       'layout':layout,'domain':d,'s8':0,'native':False,'release':'BLOCKER 001 / NO_GO','license':'© OpenStreetMap contributors, ODbL 1.0'}
    stamp=sh(js(d).encode()); town={0:d['name:en'].upper().encode('ascii')}
    b=quartet(town,roads,wr,layout);b['CTY']=(1,struct.pack('<I30x76s68x',0,town[0]));b['RD']=(len(roads),b''.join(struct.pack('<II4i36s',0,0,*box,word) for _,word,box in roads.values()))
    with tempfile.TemporaryDirectory(dir=out.parent) as t:
        tmp=Path(t)/'d';tmp.mkdir()
        for k,(n,body) in b.items():
            raw=fence(stamp,layout,b'CITY SEARCH 028')+struct.pack('<HII',ROLES[k],n,len(body)+94)+body
            (tmp/name(k)).write_bytes(raw if k=='RD' else wr.wrap_zip1(raw))
        (tmp/'unicode-source.private.json').write_text(js(ev)+'\n')
        s7=bytearray();spans=[]
        for p,rows in sorted(bindings.items()):
            spans.append([p,len(s7),len(rows)])
            for slot,rd,k in rows:s7+=struct.pack('<HBI',slot,0,rd)
        (tmp/'S7.fragment').write_bytes(s7);(tmp/'S7-spans.json').write_text(js(spans)+'\n')
        m['files']={p.name:hp(p) for p in tmp.iterdir()};(tmp/'EDITION.json').write_text(js(m)+'\n');os.rename(tmp,out)
    return m
def verify_region(repo,profile,geo,field,boundary,pin,out,expected):
    need(hp(out/'EDITION.json')==expected,'wrong regional edition');m=json.loads((out/'EDITION.json').read_bytes())
    wr,r,d,ev,roads,bindings=data(repo,profile,geo,field,boundary,pin);need(m['domain']==d and m['native'] is False and m['s8']==0,'wrong source or claim')
    for f,h in m['files'].items():need(Path(f).name==f and hp(out/f)==h,'bad regional artifact')
    need(json.loads((out/'unicode-source.private.json').read_bytes())==ev,'changed source names')
    b={};counts={}
    for role in ROLES:
        raw=(out/name(role)).read_bytes()
        if role!='RD':raw=r.unpack_physical(raw)[0]
        counts[role],b[role]=r.envelope(raw,role,fence(sh(js(d).encode()),m['layout'],b'CITY SEARCH 028'))
    def val(raw):return r.text_slot(raw)
    need(counts['CL']==counts['CTY']==1 and counts['RL']==counts['RD']==len(roads),'catalog domain')
    cityid,cname,rtoff=struct.unpack('<I36sI',b['CL']);cid,pad,longname,trail=struct.unpack('<I30s76s68s',b['CTY'])
    term=val(cname);need(cityid==cid==rtoff==0 and not any(pad+trail) and term==val(longname)==d['name:en'].upper().encode(),'foreign city')
    ct=r.trie_read(b['CT'],(term,));need(r.lookup(ct,(term,),term,exact=True)==(0,),'absent city')
    lo,hi,n=struct.unpack_from('<III',b['RT'])
    rows=list(struct.iter_unpack('<I3s46s8s',b['RL']));terms=tuple(val(s) for i,p,s,z in rows)
    need(lo==0 and hi==len(roads)-1 and len(rows)==hi+1 and len(b['RT'])==12+14*n and len(b['RD'])==60*len(roads),'bad bounds')
    trie=r.trie_read(b['RT'][12:],terms); seen=set()
    for j,(i,p,s,z) in enumerate(rows):
        c,style,*t=struct.unpack_from('<II4i36s',b['RD'],60*i)
        need(not any(p+z) and i not in seen and c==style==0 and (c,terms[j],tuple(t[:4]))==roads[i] and terms[j]==val(t[-1]) and
             r.lookup(trie,terms,terms[j],exact=True)==(j,),'RD/RT/RL mismatch');seen.add(i)
    need(seen==set(roads),'missing author RD')
    s7=(out/'S7.fragment').read_bytes();spans=json.loads((out/'S7-spans.json').read_bytes())
    at=0; count=0;logical=[]
    need([p for p,o,n in spans]==sorted(bindings),'wrong panels')
    for p,o,n in spans:
        need(o==at and n==len(bindings[p]),'wrong S7 extent');at+=7*n
        for (i,tag,rd),(slot,rid,k) in zip(struct.iter_unpack('<HBI',s7[o:at]),bindings[p],strict=True):
            need(i==slot and rd==rid and tag==0,'bad physical road');logical.append((k,rd));count+=1
    need(at==len(s7),'trailing S7');return {'profile':profile,'edition_sha256':expected,'relation':d['city_relation'],'version':d['city_version'],
          'rd_lexemes':len(roads),'source_ways':sum(len(x['ways']) for x in ev),'physical_s7_occurrences':count,
          'logical_sha256':sh(js(sorted(logical)).encode()),'unicode_sha256':sh(js(ev).encode()),'held_ways':d['hold_way_counts'],
          'source_verified':True,'native':False,'s8':0}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('op',choices=['build','verify'])
    for k in ('repo','geometry','fields','boundary','out'):p.add_argument('--'+k,type=Path,required=True)
    p.add_argument('--boundary-sha',required=True);p.add_argument('--profile',choices=CITIES,required=True);p.add_argument('--layout',choices='ab');p.add_argument('--pin')
    a=p.parse_args();args=(a.repo,a.profile,a.geometry,a.fields,a.boundary,a.boundary_sha,a.out)
    print(js(compile_region(*args,a.layout) if a.op=='build' else verify_region(*args,a.pin)))
