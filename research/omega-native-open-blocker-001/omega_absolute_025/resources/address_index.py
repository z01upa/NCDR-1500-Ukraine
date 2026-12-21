"""Non-drivable OSM civic/name catalogue. Public code, private derived index."""
import argparse, hashlib, json, os, re, sqlite3, tempfile, unicodedata
from contextlib import closing
from pathlib import Path
SCHEMA='omega025-civic-catalogue/1'
AUDIT_BASE='https://www.openstreetmap.org/copyright'
STATUS=('ADDRESS_IDENTITY','GEOMETRY_CONFIRMED','ENTRANCE_CONFIRMED','PEDESTRIAN_CONNECTION','VEHICLE_ACCESS','POSITION_CONFIRMED','SIDE_CONFIRMED','OEM_ENCODING_CONFIRMED')
SETTLEMENTS={'city','town','village','hamlet','suburb','locality','isolated_dwelling','municipality'}
OWNER_TAGS=('addr:country','addr:state','addr:province','addr:district','addr:subdistrict','addr:suburb')
SQL="""
PRAGMA temp_store=FILE;
CREATE TABLE entries(kind TEXT,id INTEGER,category TEXT,city TEXT,street TEXT,house TEXT,owner TEXT,version INTEGER,geom INTEGER,entrance INTEGER,evidence TEXT,PRIMARY KEY(kind,id,category)) WITHOUT ROWID;
CREATE TABLE terms(axis TEXT,term TEXT,kind TEXT,id INTEGER,category TEXT,PRIMARY KEY(axis,term,kind,id,category)) WITHOUT ROWID;
CREATE TABLE manifest(k TEXT PRIMARY KEY,v TEXT NOT NULL) WITHOUT ROWID;
"""
def canon(x):
    return json.dumps(x,ensure_ascii=False,separators=(',',':'),sort_keys=True,allow_nan=False)
def norm(s):
    # Keep scripts, suffixes, digits and punctuation distinct except documented apostrophe variants.
    return ' '.join(unicodedata.normalize('NFKC',s).casefold().translate(str.maketrans({"’":"'","ʼ":"'","‘":"'"})).split())
def ro(path):
    return sqlite3.connect(Path(path).resolve(strict=True).as_uri()+'?mode=ro',uri=True)
def rows_hash(db,sql):
    h=hashlib.sha256()
    for row in db.execute(sql):
        h.update(canon(row).encode()+b'\n')
    return h.hexdigest()
def provenance(db,pin):
    if not re.fullmatch('[0-9a-f]{64}',pin or ''): raise ValueError('expected exact source SHA-256')
    v=json.loads(db.execute("SELECT value FROM manifest WHERE key='receipt'").fetchone()[0])
    if v.get('schema')!='omega023-osm-index/v1' or v.get('source_sha256')!=pin: raise ValueError('source edition mismatch')
    parts={}
    for name,sel in [('geometry','kind,id,lon_e7,lat_e7'),('semantics','kind,id,tags'),('metadata','kind,id,version,stamp,metadata')]:
        parts[name+'_sha256']=rows_hash(db,'SELECT '+sel+' FROM objects ORDER BY kind,id')
    parts['membership_sha256']=rows_hash(db,'SELECT * FROM refs ORDER BY owner_kind,owner_id,ordinal')
    if any(v.get(k)!=h for k,h in parts.items()) or hashlib.sha256(canon(parts).encode()).hexdigest()!=v['index_sha256']:
        raise ValueError('source rows disagree with O23 index receipt')
    return v
def aliases(tag,base):
    for k,v in tag.items():
        if not isinstance(v,str) or not v.strip():continue
        if k==base or (k.startswith(base+':') and re.fullmatch('[a-z]{2,3}(?:-[A-Za-z0-9]+)?', k[len(base)+1:])): yield v
    if base=='name':
        for k in ('alt_name','loc_name','official_name','short_name'):
            for s in tag.get(k,'').split(';'):
                if s.strip():yield s.strip()
def geo(db,k,i,x,y,b):
    if k=='node':
        g=isinstance(x,int) and isinstance(y,int) and abs(x)<=1800000000 and abs(y)<=900000000
        return int(g),bool(g and (b is None or (b[0]<=x<=b[2] and b[1]<=y<=b[3])))
    if k!='way':return 0,b is None
    n=0;good=True;inside=False
    for x,y,typ in db.execute("SELECT o.lon_e7,o.lat_e7,r.target_kind FROM refs r LEFT JOIN objects o ON o.kind=r.target_kind AND o.id=r.target_id WHERE r.owner_kind='way' AND r.owner_id=? ORDER BY r.ordinal",(i,)):
        g,ok=geo(db,'node',0,x,y,b)
        n+=1;good &= bool(g and typ=='node');inside |= ok
    return int(good and n>=2), b is None or inside
def build(source,output,source_sha,profile='',bbox_e7=None):
    b=None if bbox_e7 is None else list(bbox_e7)
    boxes=[b] if b is not None else None
    if b is None and profile in ('kharkiv','pisochyn','dnipro','kryvyi-rih','multiregion-windows'):
        import importlib.util
        path=Path(__file__).resolve().parents[1]/'geometry'/'neutral_geometry_025.py'
        spec=importlib.util.spec_from_file_location('o25_geometry_scopes',path)
        mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
        boxes=mod.boxes_for(profile,None)
    if b is not None and not (len(b)==4 and all(type(v) is int for v in b) and -1800000000<=b[0]<=b[2]<=1800000000 and -900000000<=b[1]<=b[3]<=900000000):raise ValueError('bbox order or E7 range')
    out=Path(output)
    if os.path.lexists(out):raise FileExistsError(out)
    with closing(ro(source)) as src,tempfile.TemporaryDirectory(dir=out.parent) as td:
        src.execute('BEGIN'); receipt=provenance(src,source_sha); tmp=Path(td)/'index.db'
        with closing(sqlite3.connect(tmp)) as db:
            db.executescript(SQL);db.execute('BEGIN')
            for k,i,ver,x,y,j in src.execute("SELECT kind,id,version,lon_e7,lat_e7,tags FROM objects WHERE tags!='{}' ORDER BY kind,id"):
                t=json.loads(j);city=t.get('addr:city','');street=t.get('addr:street','');house=t.get('addr:housenumber','')
                name=t.get('name') or t.get('name:uk',''); owner={tag:t[tag] for tag in OWNER_TAGS if t.get(tag)}
                cats=[]
                if house.strip():cats.append(('address',city,street,house))
                if t.get('place') in SETTLEMENTS and name.strip():cats.append(('settlement',name,'',''))
                if k=='way' and t.get('highway') and name.strip():cats.append(('street',city,name,''))
                if not cats:continue
                g,inside=geo(src,k,i,x,y,None) if boxes is None else tuple(map(max,zip(*(geo(src,k,i,x,y,one) for one in boxes))))
                if not inside:continue
                for cat,c,s,num in cats:
                    ct=list(aliases(t,'name' if cat=='settlement' else 'addr:city'))
                    st=[] if cat=='settlement' else list(aliases(t,'name' if cat=='street' else 'addr:street'))
                    evidence={key:val for key,val in t.items() if key.startswith(('addr:','name:')) or key in ('name','place','short_name','alt_name','loc_name','official_name','entrance','highway')}
                    # No entrance inferred from a way containing an entrance node.
                    ent=int(k=='node' and t.get('entrance') in {'yes','main','secondary','service','exit','staircase','home'})
                    db.execute('INSERT INTO entries VALUES(?,?,?,?,?,?,?,?,?,?,?)',(k,i,cat,c,s,num,canon(owner),ver,g,ent,canon(evidence)))
                    terms={ (axis,norm(val),k,i,cat) for axis,vals in [('city',ct),('street',st),('house',[num]),('owner',owner.values())] for val in vals if norm(val) }
                    db.executemany('INSERT INTO terms VALUES(?,?,?,?,?)',sorted(terms))
            m={'schema':SCHEMA,'profile':profile,'bbox_e7':boxes,'source_sha256':source_sha,'source_index_sha256':receipt['index_sha256'],'entry_digest':rows_hash(db,'SELECT * FROM entries ORDER BY kind,id,category'),'term_digest':rows_hash(db,'SELECT * FROM terms ORDER BY axis,term,kind,id,category'),'counts':dict(db.execute('SELECT category,count(*) FROM entries GROUP BY category')),'real_s8':0,'scope':'PRIVATE_CIVIC_SEARCH_ONLY','source_license':'© OpenStreetMap contributors, ODbL 1.0','source_attribution_url':AUDIT_BASE}
            db.execute("INSERT INTO manifest VALUES('receipt',?)",(canon(m),));db.commit()
        verify(tmp,source_sha); os.link(tmp,out)
    return m
def get_manifest(db):
    row=db.execute("SELECT v FROM manifest WHERE k='receipt'").fetchone()
    v=json.loads(row[0]) if row else {}
    if v.get('schema')!=SCHEMA:raise ValueError('wrong address format')
    return v
def verify(index,source_sha=None):
    with closing(ro(index)) as db:
        db.execute('BEGIN')
        v=get_manifest(db)
        if source_sha is not None and v['source_sha256']!=source_sha:raise ValueError('wrong edition')
        if db.execute('PRAGMA integrity_check').fetchone()!=('ok',):raise ValueError('database integrity')
        if rows_hash(db,'SELECT * FROM entries ORDER BY kind,id,category')!=v['entry_digest'] or rows_hash(db,'SELECT * FROM terms ORDER BY axis,term,kind,id,category')!=v['term_digest']:raise ValueError('changed catalogue')
        if dict(db.execute('SELECT category,count(*) FROM entries GROUP BY category'))!=v['counts']:raise ValueError('count mismatch')
        if db.execute('SELECT 1 FROM terms t LEFT JOIN entries e USING(kind,id,category) WHERE e.id IS NULL LIMIT 1').fetchone():raise ValueError('dangling index term')
        return v
def search(index,city=None,street=None,house=None,owner=None,limit=50,category=None,prefix=False):
    if not isinstance(limit,int) or not 1<=limit<=500:raise ValueError('limit must be 1..500')
    cond=[];args=[]
    for axis,val in [('city',city),('street',street),('house',house),('owner',owner)]:
        if val is None:continue
        term=norm(val)
        if not term:raise ValueError('empty search term')
        op='term=?';ap=[term]
        if prefix and axis in ('city','street'):
            op="term>=? AND substr(term,1,length(?))=?";ap=[term,term,term]
        cond.append('(e.kind,e.id,e.category) IN (SELECT kind,id,category FROM terms WHERE axis=? AND '+op+')');args.extend([axis,*ap])
    if not cond:raise ValueError('specify a search term')
    if category is not None:
        if category not in ('settlement','street','address'):raise ValueError('category')
        cond.append('e.category=?');args.append(category)
    q=' FROM entries e WHERE '+' AND '.join(cond)
    with closing(ro(index)) as db:
        db.execute('BEGIN');m=get_manifest(db)
        total=db.execute('SELECT count(*)'+q,args).fetchone()[0];items=[]
        for k,i,cat,c,s,h,adm,ver,g,ent,ev in db.execute('SELECT *'+q+' ORDER BY e.city,e.street,e.house,e.kind,e.id,e.category LIMIT ?',args+[limit]):
            flags={key:'UNCONFIRMED' for key in STATUS}
            if cat=='address' and h and (s or json.loads(ev).get('addr:place')):flags['ADDRESS_IDENTITY']='SOURCE_TAGGED'
            if g:flags['GEOMETRY_CONFIRMED']='SOURCE_GEOMETRY_ONLY'
            if ent:flags['ENTRANCE_CONFIRMED']='SOURCE_ENTRANCE_TAG_ONLY'
            items.append({'city':c,'street':s,'house':h,'owner_tags':json.loads(adm),'source_id':f'{k}/{i}','source_version':ver,'category':cat,'status':flags,'route_target':False})
    return {'schema':SCHEMA,'source_sha256':m['source_sha256'],'total':total,'returned':len(items),'truncated':total>len(items),'ambiguous':total>1,'items':items,'route_targets':0}
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='action',required=True)
    b=sub.add_parser('build');b.add_argument('source');b.add_argument('output');b.add_argument('--source-sha',required=True);b.add_argument('--profile',default='');b.add_argument('--bbox-e7',type=int,nargs=4)
    s=sub.add_parser('search');s.add_argument('index')
    for f in ('city','street','house','owner','category'):s.add_argument('--'+f)
    s.add_argument('--limit',type=int,default=50);s.add_argument('--prefix',action='store_true')
    v=sub.add_parser('verify');v.add_argument('index');v.add_argument('--source-sha')
    a=vars(p.parse_args());action=a.pop('action');print(canon(globals()[action](**a)))
if __name__=='__main__':main()
