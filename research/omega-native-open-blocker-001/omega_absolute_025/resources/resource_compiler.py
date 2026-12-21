"""Compile/read back diagnostic name/segment links from true neutral geometry; not NCDR wire resources."""
import argparse,ctypes,hashlib,json,os,sqlite3,sys,tempfile
from pathlib import Path
from contextlib import closing
import importlib.util
_here=Path(__file__).resolve().parent
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod
a=module('o25_civic',_here/'address_index.py')
g=module('o25_geography',_here.parent/'geometry'/'neutral_geometry_025.py')
ROLES='MP0 RT FEA PDX RD CTY RL IOF IL CT CL ZONE.CFG'.split()
DEPS={
 'MP0':['parcel catalogue','road arms','physical references','turn/access encoding'],
 'RT':['CT/CL administrative owner','RL intervals'],
 'FEA':['exact MP0','FEA stroke classes','scale','glyphs and anchor grid'],
 'PDX':['primary and secondary selectors','CTY','RD/TYP','MP0 S5/S8'],
 'RD':['MP0 S7 ranges','TYP naming cohort'],
 'CTY':['independent locality owners and names'],
 'RL':['RD street ordinals','CTY owners','TYP','S7'],
 'IOF':['explicit source owner directions','IL offsets','typed S4/S5/S7'],
 'IL':['explicit direction','typed S4/S5/S7','owner/neighbor RD','IOF'],
 'CT':['confirmed admin search owners','CL ranges'],
 'CL':['proven CTY owner','RT root'],
 'ZONE.CFG':['ABC','CT','CL','CTY','RD','RT','RL','IOF','IL','PDX'],
 'TYP':['ordinary name extension types','RD']
}
LIMIT={
 'MP0':'neutral real geometry is not OEM physical or routing encoding',
 'RT':'no real wire administrative-owner to RL domain',
 'FEA':'diagnostic labels are not a wire FEA or Atlas surface',
 'PDX':'no per-catalogue selector provenance or real S8',
 'RD':'no target MP0 S7 physical label ranges for real ways',
 'CTY':'locality names do not prove OEM administrative record ownership',
 'RL':'no verified real RD/CTY/S7 physical binding',
 'IOF':'explicit directional groups and ordered IL not known for real owners',
 'IL':'geometric incidence does not prove directed or implicit civic junction',
 'CT':'no proven real search-tree owners',
 'CL':'must not invent a CL record per CTY; no real RT roots',
 'ZONE.CFG':'ten declarations do not prove remaining fields, author values or native optionality',
 'TYP':'no proven wire name-extension repertoire for real source names'
}
REF='research/omega-native-open-blocker-001/omega_absolute_022/resources'
def hfile(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def baseline(base):
    path=Path(base)/REF/'ADDRESS-RESOURCES-022.json'
    if hfile(path)!='af4246a62abf959d54bd200098bfadb0c4a52d216a6aea288d8cf5f7130397b6':raise ValueError('historical ledger not pinned')
    return json.loads(path.read_text())
def contract(base,geo,adr):
    hist=baseline(base)
    with closing(a.ro(geo)) as db:gm=dict(db.execute('SELECT k,v FROM meta'))
    if gm.get('schema')!='omega025-neutral/v1' or gm.get('disposition')!='LAB_NON_DRIVABLE_NOT_MP0':raise ValueError('not a neutral geometry')
    am=a.verify(adr,gm['source_sha256'])
    if gm['source_index_sha256']!=am['source_index_sha256'] or json.loads(gm['bbox_e7'])!=am['bbox_e7']:raise ValueError('geometry/address edition or coverage mismatch')
    return gm,am,{r:{'historical_lab':hist['role_status'].get(r,hist['TYP']),'real_wire':'HELD','native':'NOT_ACCEPTED','reason':LIMIT[r],'requires':DEPS[r]} for r in ROLES+['TYP']}
def read_inputs(db,geo,adr):
    db.execute("ATTACH DATABASE ? AS geom",(Path(geo).resolve(strict=True).as_uri()+'?mode=ro',))
    db.execute("ATTACH DATABASE ? AS civic",(Path(adr).resolve(strict=True).as_uri()+'?mode=ro',))
LABELS="""WITH wn AS (SELECT id,COALESCE(NULLIF(name,''),json_extract(tags,'$."name:uk"'),'') AS display,
 CASE WHEN name<>'' THEN 'name' ELSE 'name:uk' END AS source_field FROM geom.ways)
 SELECT w.id,w.display,w.source_field,COUNT(s.key),CASE WHEN c.id IS NULL THEN 0 ELSE 1 END
 FROM wn w JOIN geom.segments s ON s.way_id=w.id
 LEFT JOIN civic.entries c ON c.kind='way' AND c.id=w.id AND c.category='street' AND c.street=w.display
 WHERE w.display<>'' GROUP BY w.id,w.display,w.source_field,c.id ORDER BY w.id"""
def build(base,geometry,address,output):
    out=Path(output)
    if out.suffix.lower() in ('.iso','.img','.bin') or os.path.lexists(out): raise ValueError('new lab directory required')
    gm,am,roles=contract(base,geometry,address)
    # Keep all products unpublished until their entire directory can be committed.
    with tempfile.TemporaryDirectory(dir=out.parent) as td:
        stage=Path(td)/'payload';stage.mkdir()
        with closing(sqlite3.connect((stage/'road-catalogue.sqlite').resolve().as_uri(),uri=True)) as db:
            read_inputs(db,geometry,address)
            db.execute('CREATE TABLE labels(way_id INTEGER PRIMARY KEY,display TEXT NOT NULL,source_field TEXT NOT NULL,segments INTEGER NOT NULL,identical_source_street INTEGER NOT NULL)')
            db.executemany('INSERT INTO labels VALUES(?,?,?,?,?)',db.execute(LABELS))
            labels=db.execute('SELECT COUNT(*),COALESCE(SUM(segments),0),COALESCE(SUM(identical_source_street),0) FROM labels').fetchone();db.commit()
        m={'schema':'omega025-real-resource-catalogue/1','geometry_sha256':gm['geometry_sha256'],'source_sha256':gm['source_sha256'],'source_index_sha256':gm['source_index_sha256'],'address_digest':am['entry_digest'],'address_term_digest':am['term_digest'],'bbox_e7':am['bbox_e7'],'geometry_profile':gm['profile'],'physical_layout':gm['layout'],'geo_parcel_tile_e7':gm['tile_e7'],'roles':roles,'diagnostic_file_sha256':hfile(stage/'road-catalogue.sqlite'),'road_labels':labels[0],'labelled_logical_segments':labels[1],'identical_way_street_records':labels[2],'new_wire_roles':[],'real_s8':0,'release':'BLOCKER 001 / NO_GO','attribution':'© OpenStreetMap contributors; ODbL 1.0'}
        (stage/'RESOURCE-READINESS.json').write_text(a.canon(m)+'\n')
        verify(base,geometry,address,stage)
        # Atomic no-replace publication: readers never see half the catalogue.
        if sys.platform.startswith('linux'):
            lib=ctypes.CDLL(None,use_errno=True)
            if not hasattr(lib,'renameat2'):raise RuntimeError('safe atomic rename not supported')
            if lib.renameat2(-100,os.fsencode(stage),-100,os.fsencode(out),1):
                e=ctypes.get_errno();raise OSError(e,os.strerror(e),out)
        elif os.name=='nt':os.rename(stage,out)
        else:raise RuntimeError('no qualified exclusive directory publication on this platform')
    return m
def verify(base,geometry,address,output):
    stage=Path(output)
    g.verify(geometry)
    if set(x.name for x in stage.iterdir())!={'road-catalogue.sqlite','RESOURCE-READINESS.json'}:raise ValueError('unexpected/missing files')
    gm,am,roles=contract(base,geometry,address)
    m=json.loads((stage/'RESOURCE-READINESS.json').read_text())
    if (m.get('schema')!='omega025-real-resource-catalogue/1' or m.get('roles')!=roles or m.get('release')!='BLOCKER 001 / NO_GO' or m.get('real_s8')!=0 or m.get('new_wire_roles')!=[] or m.get('geometry_sha256')!=gm['geometry_sha256'] or m.get('address_digest')!=am['entry_digest'] or m.get('address_term_digest')!=am['term_digest'] or m.get('source_sha256')!=gm['source_sha256'] or m.get('source_index_sha256')!=gm['source_index_sha256'] or m.get('bbox_e7')!=am['bbox_e7'] or m.get('geometry_profile')!=gm['profile'] or m.get('physical_layout')!=gm['layout'] or m.get('geo_parcel_tile_e7')!=gm['tile_e7'] or m.get('diagnostic_file_sha256')!=hfile(stage/'road-catalogue.sqlite')):raise ValueError('resource manifest mismatch')
    with closing(a.ro(stage/'road-catalogue.sqlite')) as db:
        read_inputs(db,geometry,address)
        read=db.execute("""SELECT COUNT(*),COALESCE(SUM(segments),0),COALESCE(SUM(identical_source_street),0) FROM labels""").fetchone()
        if tuple(m[k] for k in ('road_labels','labelled_logical_segments','identical_way_street_records'))!=read:raise ValueError('counts')
        if db.execute("""SELECT 1 FROM labels l LEFT JOIN geom.ways w ON w.id=l.way_id WHERE w.id IS NULL OR l.display='' OR l.source_field<>CASE WHEN w.name<>'' THEN 'name' ELSE 'name:uk' END OR l.display<>COALESCE(NULLIF(w.name,''),json_extract(w.tags,'$."name:uk"'),'')
           OR l.segments<>(SELECT COUNT(*) FROM geom.segments s WHERE s.way_id=l.way_id)
           OR l.identical_source_street<>EXISTS(SELECT 1 FROM civic.entries c WHERE c.kind='way' AND c.category='street' AND c.id=l.way_id AND c.street=l.display) LIMIT 1""").fetchone():raise ValueError('dangling or stale physical source')
        if db.execute("""SELECT 1 FROM geom.ways w WHERE COALESCE(NULLIF(w.name,''),json_extract(w.tags,'$."name:uk"'),'')<>'' AND NOT EXISTS(SELECT 1 FROM labels l WHERE l.way_id=w.id) LIMIT 1""").fetchone():raise ValueError('missing labelled road')
    return m
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['build','verify'])
    for k in ('base','geometry','address','output'):p.add_argument(k)
    kw=vars(p.parse_args());action=kw.pop('action');print(a.canon(globals()[action](**kw)))
