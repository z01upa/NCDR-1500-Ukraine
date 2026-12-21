#!/usr/bin/env python3
"""MAP FACTORY v2.0 LAB engineering preview. Compile neutral datasets, not media for a vehicle."""
import argparse,contextlib,hashlib,importlib,importlib.util,json,os,platform,sqlite3,subprocess,sys
from pathlib import Path
from acceptance import matrix,file_sha
import index_regions,semantics
HOME=Path(__file__).resolve().parent;LANES=HOME.parent
BASE=Path(os.environ.get("OMEGA_BASE",HOME.parents[3])).resolve()
O=BASE/'research/omega-native-open-blocker-001';OLD=O/'omega_absolute_023'
STATUS='BLOCKER 001 / NO_GO'
sys.path.insert(0,str(OLD/'road'));sys.path.insert(0,str(OLD/'integration'))
import osm_index_023 as osm
import map_factory_023 as source
import stream_store_023 as cas

def lane(directory,name):
    p=(LANES/directory/(name+'.py')).resolve();key='omega025_'+name
    if str(p.parent) not in sys.path:sys.path.insert(0,str(p.parent))
    if key not in sys.modules:
        spec=importlib.util.spec_from_file_location(key,p);m=importlib.util.module_from_spec(spec);sys.modules[key]=m;spec.loader.exec_module(m)
    return sys.modules[key]
def encoded(x):return cas.canonical(x)
def write(p,x):Path(p).write_bytes(encoded(x))
def jload(p):return json.loads(Path(p).read_bytes())
def get_receipt(idx):
    with contextlib.closing(source.dbopen(idx)) as c:
        if c.execute("PRAGMA quick_check").fetchone()!=('ok',):raise ValueError('damaged source index')
        r=json.loads(c.execute("SELECT value FROM manifest WHERE key='receipt'").fetchone()[0])
    if r['schema']!='omega023-osm-index/v1':raise ValueError('index schema')
    cas.sha(r['source_sha256']);return r
def rel(p):
    from importlib.metadata import version
    return {'code':{str(x.relative_to(LANES)):file_sha(x) for x in sorted(set(p+[HOME/'master_cli.py']))},'python':platform.python_version(),'sqlite':sqlite3.sqlite_version,'Pillow':version('Pillow'),'fonttools':version('fonttools')}
def edition(store,m,pin):
    offline=lane('provider','offline_provider')
    with offline.Provider(store.root,m,pin) as p:return offline.audit(p)
def blocked():
    return {'status':STATUS,'release':False,'iso':False,'driving':False,'base024_verified':False,'fallback_engineering_base':'bc5c6e368c446a980572bd31c7e8dd1705e39399','oem_cold_boot':False,'w32a':False,'native_rom_bytes':None,'cdfs':False,'data_manager':False,'atlas':False,'route_calculation':False,'physical_acceptance':False}
class FactoryStore(cas.Store):
    """Separate root namespace and sealed generation schema; reuse the v1.4 storage primitives."""
    def __init__(self,path):
        self.root=Path(path).absolute()
        cas.need(self.root.resolve()==self.root and self.root.name.endswith('.FACTORY.NON_DRIVABLE'),'use a real dedicated *.FACTORY.NON_DRIVABLE directory')
    def generation(self,gid=None,verify=True,block=cas.CHUNK):
        if gid is None:gid=cas.read_bounded(self.root/'ACTIVE',66).decode().strip()
        b=cas.read_bounded(self.root/'generations'/cas.sha(gid))
        if cas.digest(b)!=gid:raise ValueError('generation manifest digest')
        m=json.loads(b);cas.need(m.get('schema')=='omega025-neutral-generation/v1' and m.get('release') is False,'wrong generation')
        if verify:
            for v in m['objects'].values():self.checked(v,block)
        return gid,m

def normalize(src,out):
    """Canonicalize logical SQLite contents, including rowids and explicit indexes;
    avoids history-dependent free pages/change counters from valid prefix reuse."""
    with contextlib.closing(source.dbopen(src)) as a,contextlib.closing(sqlite3.connect(out)) as b:
        b.execute('PRAGMA foreign_keys=OFF');b.execute('BEGIN')
        for table,ddl in a.execute("SELECT name,sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"):
            if not table.replace('_','').isalnum():raise ValueError("invalid geometry table identifier")
            b.execute(ddl)
            cols=list(a.execute("PRAGMA table_info("+table+")"))
            pk=[r[1] for r in sorted(cols,key=lambda r:r[5]) if r[5]]
            if not pk or any(not n.replace('_','').isalnum() for n in pk):raise ValueError('unexpected geometry key')
            b.executemany("INSERT INTO "+table+" VALUES("+','.join('?'*len(cols))+")",a.execute("SELECT * FROM "+table+" ORDER BY "+','.join(pk)))
        for ddl, in a.execute("SELECT sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL ORDER BY name"):b.execute(ddl)
        b.commit()
def policy_key(geom):
    # Includes every input the source-policy ledger reads; does not include unrelated civic edits.
    h=hashlib.sha256()
    for row in semantics.rows(geom):h.update(semantics.canon(row))
    return h.hexdigest()

def civic_projection(index,addr,cfg):
    """Hash all rows capable of contributing search terms, source versions, and every
    candidate way's referenced geometry. Over-invalidates outside selection; never
    uses a changed raw file hash as proof that an index is unchanged."""
    h=hashlib.sha256();h.update(encoded(cfg))
    with contextlib.closing(source.dbopen(index)) as c:
        for k,i,ver,x,y,j in c.execute("SELECT kind,id,version,lon_e7,lat_e7,tags FROM objects WHERE tags!='{}' ORDER BY kind,id"):
            t=json.loads(j);name=t.get('name') or t.get('name:uk','')
            if not (t.get('addr:housenumber','').strip() or (name.strip() and (t.get('place') in addr.SETTLEMENTS or k=='way' and t.get('highway')))):continue
            sel={a:v for a,v in t.items() if a.startswith(('addr:','name:')) or a in ('place','name','entrance','highway','alt_name','short_name','loc_name','official_name')}
            h.update(encoded([k,i,ver,x,y,sel]))
            if k=='way':
                for row in c.execute("SELECT r.ordinal,r.target_kind,r.target_id,o.lon_e7,o.lat_e7 FROM refs r LEFT JOIN objects o ON o.kind=r.target_kind AND o.id=r.target_id WHERE owner_kind='way' AND owner_id=? ORDER BY ordinal",(i,)):h.update(encoded(row))
    return h.hexdigest()
def packstore(store,index,index_pin,profile,*,bbox=None,layout='xy',tile=50000,reserve=1<<24,hook=lambda _:None):
    """Lock, build/verify actual outputs, fsync and switch ACTIVE only after full success."""
    from importlib.metadata import version
    store=FactoryStore(store);index=Path(index)
    cas.sha(index_pin);cas.need(file_sha(index)==index_pin,'source index pin mismatch');r=get_receipt(index)
    geo=lane('geometry','neutral_geometry_025');addr=lane('resources','address_index');res=lane('resources','resource_compiler');view=lane('navigation','diagnostic')
    boxes=geo.boxes_for(profile,bbox)
    
    bounds=boxes[0] if boxes and len(boxes)==1 else None
    with store.lock(write=True,create=True),store.transaction() as tmp:
        cas.freecheck(store.root,reserve)
        prior=None
        if (store.root/'ACTIVE').exists(): _,prior=store.generation()
        objects={};stages={};reused=[];rebuilt=[];detail={}
        def stage(k,deps,code,run):
            key=cas.digest(encoded([k,deps,rel(code)]));old=(prior or {}).get('stages',{}).get(k,{})
            if old.get('key')==key:
                stages[k]=old;objects.update({n:prior['objects'][n] for n in old['names']});reused.append(k);return
            cas.freecheck(store.root,reserve);files=run();cas.need(files,'no stage products')
            for n,p in sorted(files.items()):
                h,size=cas.stream(p);objects[n]=store.install(p,h,size)
            stages[k]={'key':key,'names':sorted(files)};rebuilt.append(k);hook(k)
        def obj(n):return store.object(objects[n]['sha256'])
        def gen_geom():
            p=tmp/'geometry.sqlite'
            if prior and 'geometry.sqlite' in prior['objects'] and hasattr(geo,'rebind') and hasattr(geo,'projection'):
                oldp=store.object(prior['objects']['geometry.sqlite']['sha256'])
                # Only geometrically identical source may reuse physical tables; delegated rebind proves this.
                if prior['config']==cfg and prior.get('geometry_projection')==projection and prior.get('geom_recipe')==geom_recipe:
                    detail['geometry']='same spatial projection; retained segment/parcel tables, refreshed edition and policy';geo.rebind(index,oldp,p,profile=profile,tile_e7=tile,layout=layout,bbox=bbox)
                else:geo.build(index,p,profile=profile,tile_e7=tile,layout=layout,bbox=bbox)
            else:geo.build(index,p,profile=profile,tile_e7=tile,layout=layout,bbox=bbox)
            normalized=tmp/'canonical-geometry.sqlite';normalize(p,normalized);geo.verify(normalized);return {'geometry.sqlite':normalized}
        cfg={'profile':profile,'bbox':list(bbox) if bbox else None,'tile':tile,'layout':layout}
        geom_recipe=file_sha(Path(geo.__file__));projection=None
        if hasattr(geo,'projection'):projection=geo.projection(index,profile=profile,tile_e7=tile,layout=layout,bbox=bbox)
        stage('geometry',[index_pin,cfg],[Path(geo.__file__)],gen_geom)
        def gen_addr():
            p=tmp/'addresses.sqlite'
            if prior and prior.get('civic_projection')==civic and prior.get('addr_recipe')==addr_recipe:
                # Raw snapshot/read index must still pass independent O23 content checks.
                with contextlib.closing(source.dbopen(index)) as src:addr.provenance(src,r['source_sha256'])
                with contextlib.closing(source.dbopen(store.object(prior['objects']['addresses.sqlite']['sha256']))) as old,contextlib.closing(sqlite3.connect(p)) as db:
                    old.backup(db);ar=addr.get_manifest(db);ar.update(source_sha256=r['source_sha256'],source_index_sha256=r['index_sha256'])
                    db.execute("UPDATE manifest SET v=? WHERE k='receipt'",(addr.canon(ar),));db.commit()
                detail['addresses']='same civic claim and geometry inputs; retained all search entries/terms, refreshed edition'
            else:addr.build(index,p,r['source_sha256'],profile=profile,bbox_e7=bounds)
            normalized=tmp/'canonical-addresses.sqlite';normalize(p,normalized);addr.verify(normalized,r['source_sha256']);return {'addresses.sqlite':normalized}
        addr_recipe=file_sha(Path(addr.__file__));civic=civic_projection(index,addr,[profile,boxes,addr_recipe]);stage('addresses',[index_pin,profile,bounds],[Path(addr.__file__)],gen_addr)
        def gen_sem():
            p=tmp/'policy.jsonl';semantics.build(obj('geometry.sqlite'),p);semantics.verify(obj('geometry.sqlite'),p);return {'policy.jsonl':p}
        stage('semantics',[policy_key(obj('geometry.sqlite'))],[HOME/'semantics.py'],gen_sem)
        def gen_nav():
            policy=lane('navigation','source_policy')
            report=policy.audit(obj('geometry.sqlite'))
            cas.need(report['native_route'] is False and report['road_permissions_granted']==0,'unsafe policy audit')
            p=tmp/'navigation.json';write(p,report);return {'navigation.json':p}
        stage('navigation',[objects['geometry.sqlite']['sha256']],[LANES/'navigation/source_policy.py',LANES/'navigation/oracle.py'],gen_nav)
        def gen_res():
            p=tmp/'resources';res.build(BASE,obj('geometry.sqlite'),obj('addresses.sqlite'),p)
            res.verify(BASE,obj('geometry.sqlite'),obj('addresses.sqlite'),p)
            return {'resources/'+f.relative_to(p).as_posix():f for f in p.rglob('*') if f.is_file()}
        stage('resources',[objects['geometry.sqlite']['sha256'],objects['addresses.sqlite']['sha256']],[Path(res.__file__),Path(addr.__file__),Path(geo.__file__)],gen_res)
        def gen_view():
            p=tmp/'diagnostic.png';v=None
            if prior and 'frame.json' in prior['objects'] and prior.get('config')==cfg:
                oldr=jload(store.object(prior['objects']['frame.json']['sha256']))
                if oldr.get('renderer_sha256')==file_sha(Path(view.__file__)) and oldr.get('font_sha256')==file_sha(view.DEFAULT_FONT) and oldr.get('labels_enabled') is True:
                    try:v=view.rebind_frame(store.object(prior['objects']['diagnostic.png']['sha256']),oldr,obj('geometry.sqlite'),p)
                    except ValueError:pass # no cache hit: make a fresh frame
                    else:detail['render']='same verified view geometry, glyphs and camera; reused pixels; resealed PNG source provenance'
            if v is None:v=view.render(obj('geometry.sqlite'),p,labels=True)
            cas.need(p.is_file(),'missing raster')
            q=tmp/'frame.json';write(q,v);return {'diagnostic.png':p,'frame.json':q}
        # Renderer reads geometry *and* policy/issues; hash exact input, not geometry alone.
        stage('render',[objects['geometry.sqlite']['sha256'],file_sha(view.DEFAULT_FONT)],[Path(view.__file__)],gen_view)
        def gen_ed():
            p=tmp/'edition.json';write(p,{'schema':'ncdr.offline-edition/1','kind':'authored-lab','edition':'OMEGA025-LAB','files':[{'key':n.replace('/','_'),'path':'objects/'+v['sha256'],'size':v['size'],'sha256':v['sha256']} for n,v in sorted(objects.items())]})
            aud=edition(store,p,file_sha(p));q=tmp/'provider-audit.json';write(q,aud)
            return {'edition.json':p,'provider-audit.json':q}
        stage('offline-open',[dict(objects)],[LANES/'provider/offline_provider.py'],gen_ed)
        cas.need(file_sha(index)==index_pin,'input changed during compile');cas.freecheck(store.root,reserve)
        m={**blocked(),'schema':'omega025-neutral-generation/v1','config':cfg,'index_sha256':index_pin,'source_sha256':r['source_sha256'],'source_format':r['format'],'civic_projection':civic,'addr_recipe':addr_recipe,'source_origin':r.get('root_metadata',{}).get('parent_source_sha256',r['source_sha256']),'geom_recipe':geom_recipe,'geometry_projection':projection,'stages':stages,'objects':objects}
        hook('before_active');gid=store.commit(m)
    return {'generation':gid,'rebuilt':rebuilt,'reused':reused,'incremental_detail':detail,'objects':objects,'release':False}

def check(store,generation=None,deep=False):
    s=FactoryStore(store)
    with s.lock():
        gid,m=s.generation(generation)
        evidence=edition(s,s.object(m['objects']['edition.json']['sha256']),m['objects']['edition.json']['sha256'])
        cas.need(encoded(evidence)==s.object(m['objects']['provider-audit.json']['sha256']).read_bytes(),'provider reread mismatch')
        out={'generation':gid,'physical_hashes_verified':len(m['objects']),'independent_opens':evidence['count'],'status':STATUS,'release':False}
        if deep:
            import tempfile
            def path(n):return s.object(m['objects'][n]['sha256'])
            geom,ad=path('geometry.sqlite'),path('addresses.sqlite')
            v=lane('geometry','neutral_geometry_025').verify(geom)
            civic=lane('resources','address_index').verify(ad,m['source_sha256'])
            cas.need(v['source_sha256']==m['source_sha256'],'geometry source mismatch')
            lbl=semantics.verify(geom,path('policy.jsonl'));n=lane('navigation','source_policy').audit(geom)
            cas.need(n==jload(path('navigation.json')),'navigation policy drift')
            with tempfile.TemporaryDirectory() as t:
                d=Path(t);rd=d/'resources';rd.mkdir()
                for name in m['objects']:
                    if name.startswith('resources/'):
                        rel=name[len('resources/'):]
                        cas.need(rel and Path(rel).name==rel and rel not in ('.','..'),'invalid materialized resource name')
                        # May be on different filesystems: copy only the two private derived resource objects.
                        import shutil
                        shutil.copyfile(path(name),rd/rel)
                rr=lane('resources','resource_compiler').verify(BASE,geom,ad,rd)
                fr=lane('navigation','diagnostic').render(geom,d/'verify.png',labels=True)
                cas.need(jload(path('frame.json'))==fr and file_sha(d/'verify.png')==m['objects']['diagnostic.png']['sha256'],'raster replay differs')
            out['deep']={'geometry':v['geometry_sha256'],'logical_segments':v['counts']['segments'],'source_rules':n['restriction_count'],'road_labels':rr['road_labels'],'civic_entry_digest':civic['entry_digest'],'policy_rows':lbl['replayed_rows'],'independent_render_rgb_sha256':fr['rgb_sha256'],'real_s8':0}
        return out
def diff(left,right,g1=None,g2=None):
    views=[]
    for root,g in [(left,g1),(right,g2)]:
        s=FactoryStore(root)
        with s.lock():views.append(s.generation(g))
    (a,x),(b,y)=views
    return {'left':a,'right':b,'identical_generations':a==b,'different_products':sorted(n for n in x['objects'].keys()|y['objects'].keys() if x['objects'].get(n)!=y['objects'].get(n)),'identical_products':sum(v==y['objects'].get(n) for n,v in x['objects'].items()),'release':False}
def main(argv=None):
    argv=sys.argv[1:] if argv is None else list(argv)
    delegates={'source-import':(OLD/'integration/map_factory_023.py','build'),'source-verify':(OLD/'integration/map_factory_023.py','verify'),'geometry-build':(LANES/'geometry/neutral_geometry_025.py','build'),'geometry-verify':(LANES/'geometry/neutral_geometry_025.py','verify'),'address-build':(LANES/'resources/address_index.py','build'),'address-search':(LANES/'resources/address_index.py','search'),'resources-build':(LANES/'resources/resource_compiler.py','build'),'resources-verify':(LANES/'resources/resource_compiler.py','verify'),'render':(LANES/'navigation/diagnostic.py','render'),'navigation-validate':(LANES/'navigation/oracle.py','validate'),'navigation-policy':(LANES/'navigation/source_policy.py','build'),'offline-verify':(LANES/'provider/offline_provider.py','verify')}
    if argv and argv[0] in delegates:
        p,op=delegates[argv[0]]
        return subprocess.call([sys.executable,'-B',str(p),op,*argv[1:]])
    cli=argparse.ArgumentParser(description=__doc__,epilog='Delegated commands: '+', '.join(delegates)+' (append --help for exact options).')
    sp=cli.add_subparsers(dest='op',required=True)
    a=sp.add_parser('compile');a.add_argument('--store',required=True);a.add_argument('--index',required=True);a.add_argument('--index-pin',required=True);a.add_argument('--profile',required=True);a.add_argument('--bbox',type=int,nargs=4);a.add_argument('--layout',default='xy');a.add_argument('--tile',type=int,default=50000);a.add_argument('--reserve',type=int,default=1<<24)
    a=sp.add_parser('verify-generation');a.add_argument('store');a.add_argument('--generation');a.add_argument('--deep',action='store_true')
    a=sp.add_parser('compare');a.add_argument('left');a.add_argument('right');a.add_argument('--left-generation');a.add_argument('--right-generation')
    a=sp.add_parser('recover');a.add_argument('store');a.add_argument('--apply',action='store_true')
    a=sp.add_parser('region-extract');a.add_argument('index');a.add_argument('output');a.add_argument('--bbox',required=True,type=int,nargs=4)
    for op in ('semantics-build','semantics-verify'):
        a=sp.add_parser(op);a.add_argument('geometry');a.add_argument('ledger')
    for op in ('oem-status','readiness','release-guard'):sp.add_parser(op)
    a=sp.add_parser('source-index');a.add_argument('store');a.add_argument('--generation')
    a=cli.parse_args(argv)
    if a.op=='compile':result=packstore(a.store,a.index,a.index_pin,a.profile,bbox=a.bbox,layout=a.layout,tile=a.tile,reserve=a.reserve)
    elif a.op=='verify-generation':result=check(a.store,a.generation,a.deep)
    elif a.op=='compare':result=diff(a.left,a.right,a.left_generation,a.right_generation)
    elif a.op=='recover':result=FactoryStore(a.store).recover(a.apply)
    elif a.op=='region-extract':result=index_regions.extract(a.index,a.output,a.bbox,osm)
    elif a.op=='semantics-build':result=semantics.build(a.geometry,a.ledger)
    elif a.op=='semantics-verify':result=semantics.verify(a.geometry,a.ledger)
    elif a.op=='source-index':
        v=source.verify(Path(a.store),a.generation);s=cas.Store(a.store);r=v['manifest']['objects']['index'];result={'generation':v['generation'],'index':str(s.object(r['sha256'])),'sha256':r['sha256'],'source_sha256':v['manifest']['provenance']['sha256']}
    elif a.op=='readiness':result=matrix(BASE)
    elif a.op=='oem-status':
        result={'scope':'receipt inventory; no live execution by this command','files':{},**blocked()}
        for dr,names in [('platform',['OEM-EXECUTION-STATUS.json']),('provider',['SDK-QUALIFICATION.json','W32A-ACCEPTANCE.json','CDFS-ACCEPTANCE.json','DATA-MANAGER-ACCEPTANCE.json']),('navigation',['NATIVE-ROUTE-STATUS.json','ATLAS-STATUS.json'])]:
            for nm in names:
                p=LANES/dr/nm
                result['files'][nm]=({'sha256':file_sha(p),'evidence':jload(p)} if p.is_file() else {'status':'NO_RECEIPT'})
    elif a.op=='release-guard':
        mat=matrix(BASE)
        result={**blocked(),'historical_gate_count':len(mat['historical_crosswalk']),'new_full_gates':mat['new_full_gates'],'reason':'No verified O24 integration baseline / genuine OEM provider / useable native map / stationary release receipts. This program has no ISO writer.'}
    else:raise ValueError('unknown action')
    print(json.dumps(result,ensure_ascii=False,sort_keys=True));return 3 if a.op=='release-guard' else 0
if __name__=='__main__':
    try:raise SystemExit(main())
    except (OSError,ValueError,KeyError,RuntimeError,sqlite3.Error) as e: print('REFUSED:',e,file=sys.stderr);raise SystemExit(2)
