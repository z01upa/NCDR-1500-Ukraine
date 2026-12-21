"""Extract dated settlement + municipality polygons from the pinned Ukraine PBF. No geocoding or nearest-area inference."""
import argparse,hashlib,json,os,subprocess,tempfile,xml.etree.ElementTree as E
from pathlib import Path
NAT='e08b4a8f88711aea8d8c9fa89b4eb161708c79a9290e30a6aee5cf748853a881'
NAMES={'kharkiv':('Харків','Kharkiv','Харківська міська громада'),'pisochyn':('Пісочин','Pisochyn','Пісочинська селищна громада'),'dnipro':('Дніпро','Dnipro','Дніпровська міська громада'),'kryvyi-rih':('Кривий Ріг','Kryvyi Rih','Криворізька міська громада')}
def hp(path):
    with open(path,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def names(municipal):
    return {municipal,municipal.replace(' громада',' територіальна громада')}
def collect(pbf,osmium,out):
    if hp(pbf)!=NAT or out.exists():raise ValueError('wrong national snapshot or destination exists')
    run=lambda *a:subprocess.run([str(osmium),*map(str,a)],check=True,env={**os.environ,'OSMIUM_POOL_THREADS':'2'})
    with tempfile.TemporaryDirectory(dir=out.parent) as d:
        d=Path(d);rel=d/'candidates.osm';run('tags-filter','-R',pbf,'r/place=city,town,village','r/admin_level=7','n/name=Пісочин','-o',rel)
        found={k:{'settlement':[],'municipality':[]} for k in NAMES}
        labelnodes={}
        for _,e in E.iterparse(rel,events=('end',)):
            if e.tag=='node':
                t={a.get('k'):a.get('v') for a in e.findall('tag')}
                if t.get('place')=='town' and t.get('name')=='Пісочин' and t.get('name:en')=='Pisochyn':labelnodes[int(e.get('id'))]=(t,int(e.get('version')))
                e.clear();continue
            if e.tag!='relation':continue
            t={a.get('k'):a.get('v') for a in e.findall('tag')}
            for k,(uk,en,municipal) in NAMES.items():
                role=None;alias=t.get('name:en');alias_source=None
                if k=='pisochyn' and t.get('name')==uk and t.get('place')=='town' and t.get('admin_level')=='8' and t.get('boundary')=='administrative' and not alias:
                    labels=[int(a.get('ref')) for a in e.findall('member') if a.get('type')=='node' and a.get('role')=='label']
                    if len(labels)==1 and labels[0] in labelnodes:
                        lt,lv=labelnodes[labels[0]];alias=lt['name:en'];alias_source={'type':'node','id':labels[0],'version':lv,'role':'label'}
                if t.get('name')==uk and alias==en and t.get('place') in ('city','town','village'):
                    role='settlement'
                elif t.get('boundary')=='administrative' and t.get('admin_level')=='7' and t.get('name') in names(municipal):role='municipality'
                if role:found[k][role].append({'id':int(e.get('id')),'version':int(e.get('version')),'name':t['name'],'name:en':alias,'alias_source':alias_source,'place':t.get('place')})
            e.clear()
        print(json.dumps(found,ensure_ascii=False),flush=True)
        ids=sorted({v['id'] for row in found.values() for ll in row.values() for v in ll})
        if not ids:raise ValueError('no exact identities')
        ext=d/'verified.osm.pbf';geo=d/'boundaries.geojson'
        run('getid','-r',pbf,*['r'+str(i) for i in ids],'-o',ext);run('check-refs','-r',ext)
        run('export','--geometry-types','polygon','--attributes','type,id,version','--show-errors',ext,'-o',geo)
        from osgeo import ogr
        feats=json.loads(geo.read_text())['features']; idx={}
        for f in feats:
            p=f['properties']; ident=p.get('@id')
            if p.get('@type')=='relation' and ident in ids and f['geometry']['type'] in ('Polygon','MultiPolygon'):
                g=ogr.CreateGeometryFromJson(json.dumps(f['geometry']))
                if g and g.IsValid():idx[(ident,p['@version'])]=f
        admitted={};hold={}
        for k,row in found.items():
            if any(len(row[a])!=1 for a in row) or any((v['id'],v['version']) not in idx for ll in row.values() for v in ll):
                hold[k]={'reason':'missing, ambiguous or invalid exact source polygon','candidates':row};continue
            so,mu=row['settlement'][0],row['municipality'][0]
            if so['id']==mu['id']:hold[k]={'reason':'same identity cannot independently qualify both owners'};continue
            admitted[k]={'name':so['name'],'name:en':so['name:en'],'settlement':so,'municipality':mu}
        new=d/'return';new.mkdir();(new/'borders.geojson').write_bytes(geo.read_bytes())
        (new/'boundaries.json').write_text(json.dumps({'source':NAT,'relations_extract_sha256':hp(ext),'geometry_sha256':hp(geo),'admitted':admitted,'held':hold,'attribution':'© OpenStreetMap contributors, ODbL 1.0'},ensure_ascii=False,indent=2)+'\n')
        os.rename(new,out)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('pbf',type=Path);p.add_argument('osmium',type=Path);p.add_argument('new_directory',type=Path);a=p.parse_args();collect(a.pbf,a.osmium,a.new_directory)
