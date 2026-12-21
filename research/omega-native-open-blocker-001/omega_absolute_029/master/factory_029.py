"""Historic H26 offline cross-edition locator. Source OSM occurrence ↔ physical S5/S7/label.
No routable permissions, release writer, protected media or device operations."""
import argparse
import hashlib
import importlib.util
import json
import os
import sqlite3
import struct
import sys
import tempfile
import zipfile
from collections import Counter
from contextlib import closing
from pathlib import Path

ROOT=Path('research/omega-native-open-blocker-001')
SCOPE='H26 HISTORICAL / LAB / NON_DRIVABLE'
APP=0x4F32394C
def need(v,msg):
    if not v: raise ValueError(msg)
def enc(v):
    return (json.dumps(v,sort_keys=True,ensure_ascii=False,separators=(',',':'))+'\n').encode()
def pin(p):
    with open(p,'rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def module(name,p):
    spec=importlib.util.spec_from_file_location(name,p)
    m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);return m
def legacy(repo):
    return module('omega029_master_legacy',Path(repo).resolve()/ROOT/'omega_absolute_028/master/factory_028.py')
def ro(path):
    return sqlite3.connect(Path(path).resolve(strict=True).as_uri()+'?mode=ro&immutable=1',uri=True)
SQL="""
CREATE TABLE meta(k TEXT PRIMARY KEY,v TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE road(rd INTEGER PRIMARY KEY,city INTEGER NOT NULL,name BLOB NOT NULL,label_cell INTEGER,label_row INTEGER);
CREATE TABLE node(id INTEGER PRIMARY KEY,x INTEGER NOT NULL,y INTEGER NOT NULL);
CREATE TABLE s5(panel INTEGER NOT NULL,slot INTEGER NOT NULL,way INTEGER NOT NULL,seq INTEGER NOT NULL,
 a INTEGER NOT NULL,b INTEGER NOT NULL,fa INTEGER NOT NULL,ia INTEGER NOT NULL,fb INTEGER NOT NULL,ib INTEGER NOT NULL,
 metric INTEGER NOT NULL,rd INTEGER, s7 INTEGER, source_direction INTEGER NOT NULL,PRIMARY KEY(panel,slot),
 FOREIGN KEY(a) REFERENCES node(id),FOREIGN KEY(b) REFERENCES node(id),FOREIGN KEY(rd) REFERENCES road(rd),
 UNIQUE(panel,s7),CHECK(a<b AND fa IN (0,1) AND fb IN (0,1) AND fa+fb<2 AND source_direction IN (0,1) AND metric>=0 AND ((rd IS NULL)=(s7 IS NULL)))) WITHOUT ROWID;
CREATE INDEX occurrence ON s5(way,seq,panel,slot);
CREATE INDEX named ON s5(rd,panel,slot) WHERE rd IS NOT NULL;
"""
def logic(db):
    h=hashlib.sha256()
    for row in db.execute('SELECT way,seq,a,b,source_direction,metric,rd FROM s5 GROUP BY way,seq,a,b,source_direction,metric,rd ORDER BY 1,2,3,4,5,6,7'):
        h.update(struct.pack('<7q',*(x if x is not None else -1 for x in row)))
    return h.hexdigest()
def validate(db):
    need(db.execute('pragma application_id').fetchone()[0]==APP,'not an O29 locator')
    need(db.execute('pragma quick_check').fetchone()==('ok',),'damaged locator')
    need(not db.execute('pragma foreign_key_check').fetchone(),'broken node or road dependency')
    bad=db.execute("""SELECT way,seq FROM s5 GROUP BY way,seq HAVING count(*) NOT IN (1,2)
    OR count(distinct a)>1 OR count(distinct b)>1 OR count(distinct metric)>1
    OR count(distinct coalesce(rd,-1))>1 OR count(distinct source_direction)>1
    OR sum(fa) != count(*)-1 OR sum(fb) != count(*)-1 OR count(distinct panel) != count(*) LIMIT 1""").fetchone()
    need(bad is None,'inconsistent/one-sided physical copies')
    # A source ID owns exactly one local (panel, S0 slot). Neither equal XY nor a remote occurrence can create a join.
    bad=db.execute("""WITH ends AS (SELECT a AS id,panel,ia AS ix FROM s5 WHERE NOT fa
    UNION ALL SELECT b,panel,ib FROM s5 WHERE NOT fb), slots AS (SELECT DISTINCT id,panel,ix FROM ends)
    SELECT 1 FROM (SELECT id FROM slots GROUP BY id HAVING count(*)!=1
    UNION ALL SELECT -1 FROM slots GROUP BY panel,ix HAVING count(*)!=1) LIMIT 1""").fetchone()
    need(bad is None,'typed local owner ambiguity')
    check_len = any(db.execute('SELECT 1 FROM road r WHERE NOT EXISTS (SELECT 1 FROM s5 WHERE rd=r.rd) LIMIT 1'))
    need(not check_len,'RD without physical S7/S5')
    counts=dict(physical_s5=db.execute('select count(*) from s5').fetchone()[0],
                named_s7=db.execute('select count(s7) from s5').fetchone()[0],
                roads=db.execute('select count(*) from road').fetchone()[0],
                source_occurrences=db.execute('select count(*) from (select way,seq from s5 group by way,seq)').fetchone()[0],
                source_nodes=db.execute('select count(*) from node').fetchone()[0],
                confirmed_road_permissions=0,native_interparcel_transitions=0)
    counts['cross_parcel_source_pairs']=counts['physical_s5']-counts['source_occurrences']
    return counts
def build(repo,archive,geo,bundle,edition,out):
    repo=Path(repo).resolve();arch=Path(archive);g=Path(geo);out=Path(out)
    L=legacy(repo);pv,reg=L.provider_mod(repo)
    # O28 reader checks source geometry, both ordinary file families, all FEA strokes, labels and every CT→S7 dependency.
    proof=L.independent(repo,arch,g,Path(bundle),edition)
    need(proof['pack_pin']==edition and proof['native_accepted_roles']==[],'non-LAB source')
    with reg.Bundle(repo,Path(bundle),edition) as b:
        q=pv.Provider(b)
        def read(k):
            with q.open_member(k,b.stat(k)['sha256']) as f:
                z=f.read(b.stat(k)['size'])
                need(len(z)==b.stat(k)['size'] and not f.read(1),'physical member truncated')
                return z
        raw=read('MP0');rd=read('RD')
        fidx=json.loads(read('FEA.INDEX'))
    with zipfile.ZipFile(arch) as z: records=json.loads(z.read('FINAL-CROSSWALK.private.json'))['records']
    mapped={}
    for w,j,a,b,d,ha,hb,cps in records:
        for p,s,x,y in cps:
            need((p,s) not in mapped and bool(d)==(a<b),'unexpected physical/source orientation')
            mapped[p,s]=(w,j,min(a,b),max(a,b),bool(d),x,y)
    image=L.import_reader(repo).parse_mp0(raw,2976);del raw
    labels={i['rd']:(i['cell'],i['ordinal']) for i in fidx['search']}
    out.parent.mkdir(parents=True,exist_ok=True)
    need(out.name.endswith('.NON_DRIVABLE.sqlite') and not out.is_symlink(),'non-drivable database target required')
    with tempfile.TemporaryDirectory(dir=out.parent) as td:
        dest=Path(td)/'next.sqlite'
        with closing(sqlite3.connect(dest)) as d:
            d.execute('pragma application_id='+str(APP));d.execute('pragma foreign_keys=ON');d.executescript(SQL)
            with closing(ro(g)) as s: pts={n:(L.scale(x),L.scale(y)) for n,x,y in s.execute('select id,x,y from points')}
            nodes={n for r in mapped.values() for n in (r[2],r[3])}
            d.executemany('insert into node values(?,?,?)',((n,*pts[n]) for n in sorted(nodes)))
            for i,(city,suf,*v) in enumerate(struct.iter_unpack('<II4i36s',rd[94:])):
                d.execute('insert into road values(?,?,?,?,?)',(i,city,v[-1].split(b'\0',1)[0],*labels.get(i,(None,None))))
            for p,pg in enumerate(image.parcels):
                named={slot:(ix,r) for ix,(slot,r) in enumerate(pg.names.items())}
                values=[]
                for i,e in enumerate(pg.edges):
                    w,j,a,b,fw,sa,sb=mapped.pop((p,i)); (fa,ia),(fb,ib)=e.ends
                    need(e.ends==(tuple(sa),tuple(sb)) and (pg.foreign if fa else pg.positions)[ia]==pts[a] and (pg.foreign if fb else pg.positions)[ib]==pts[b],'typed physical source correspondence')
                    need(e.length==L.measured(pts[a],pts[b]),'physical metric mismatch')
                    s7,r=named.get(i,(None,None));values.append((p,i,w,j,a,b,fa,ia,fb,ib,e.length,r,s7,fw))
                d.executemany('insert into s5 values('+','.join('?'*14)+')',values)
            need(not mapped,'source occurrence missing')
            counts=validate(d);ld=logic(d)
            need(counts['source_occurrences']==len(records) and counts['named_s7']==proof['mp0']['s7_verified'],'logical/physical coverage')
            meta={'scope':SCOPE,'edition':edition,'logical_sha256':ld,'source_geometry':pin(g),'layout':proof['layout'],'mp0':proof['asset_pins']['MP0'],'fea':proof['asset_pins']['FEA']}
            d.executemany('insert into meta values(?,?)',sorted(meta.items()));d.commit()
        with closing(ro(dest)) as q:need(validate(q)==counts and logic(q)==ld,'independent indexed readback')
        # Existing active output survives all validation errors; publish a single complete database.
        with dest.open('rb') as f:os.fsync(f.fileno())
        os.replace(dest,out);fd=os.open(out.parent,os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)
    return {**counts,**meta,'db_sha256':pin(out),'bytes':out.stat().st_size,'complete_h26_lab_roles':proof['complete_lab_roles'],'native_accepted':0}
def validate_against(db, reference):
    """Cross-check mutable candidate rows against another independently admitted physical edition.
    Explicit column comparisons catch row loss/crossed typing without trusting a reported digest."""
    validate(db)
    db.execute('attach database ? as reference',(Path(reference).resolve(strict=True).as_uri()+'?mode=ro&immutable=1',))
    try:
        need(dict(db.execute('select * from main.meta'))['source_geometry']==dict(db.execute('select * from reference.meta'))['source_geometry'],'different reference geometry')
        for t,cols in (('node','id,x,y'),('road','rd,city,name'),('s5','way,seq,a,b,fa,fb,metric,rd,source_direction,panel,slot,ia,ib,s7')):
            # Admitted H26 twins keep physical S5 slots; container compression alone must not be counted as different keys.
            for a,b in (('main','reference'),('reference','main')):
                need(db.execute('select '+cols+' from '+a+'.'+t+' except select '+cols+' from '+b+'.'+t+' limit 1').fetchone() is None,'actual edition rows differ: '+t)
        need({t[1] for t in db.execute('pragma main.table_info(s5)')}=={'panel','slot','way','seq','a','b','fa','ia','fb','ib','metric','rd','s7','source_direction'},'unsupported routing or service field')
    finally:db.execute('detach database reference')
    return {'physical_placements_match':True,'native':False,'native_transitions':0}
def query(file,expected,edition,logical,keys):
    need(pin(file)==expected,'locator bytes differ')
    with closing(ro(file)) as db:
        meta=dict(db.execute('select k,v from meta'))
        need(meta['edition']==edition,'foreign edition')
        cond='way=? and seq=?' if logical else 'panel=? and slot=?'
        rows=[dict(zip(('panel','s5','way','ordinal','a','b','metric','s7','rd','street','city','label_cell','label_ordinal'),r)) for r in db.execute('select panel,slot,way,seq,a,b,metric,s7,s5.rd,cast(name as text),city,label_cell,label_row from s5 left join road using(rd) where '+cond+' order by panel,slot',tuple(keys))]
        return {'rows':rows,'scope':SCOPE,'edition':edition,'route_permission':None,'native':False}
def cli():
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest='cmd',required=True)
    a=s.add_parser('index-h26')
    for k in ('repo','archive','geometry','bundle','edition','out'):a.add_argument(k)
    for t in ('source','physical'):
        a=s.add_parser(t)
        for k in ('database','db_pin','edition'):a.add_argument(k)
        a.add_argument('key',type=int,nargs=2)
    a=s.add_parser('converge-h26',help='compile and read H26+TYP+FEA+locator as a real offline edition')
    for k in ('repo','lanes','archive','geo','src_bundle','src_pin','work'):a.add_argument(k)
    a=s.add_parser('converge-dated',help='stage and independently read actual partial MP0 fields, search, TYP and multiscale FEA')
    for k in ('repo','lanes','geo','fields','search','typed','old_fea','new_fea','out'):a.add_argument(k)
    a=s.add_parser('hydrate-dated',help='compile and physically verify the final LAB label layer and typed search in one pack')
    for k in ('repo','lanes','master','master_pin','typed','typed_pin','out'):a.add_argument(k)
    a=s.add_parser('lookup-graphics',help='actual typed street search ending at physical dated FEA label readback')
    for k in ('repo','lanes','snapshot','edition','city','street'):a.add_argument(k)
    a=s.add_parser('topology',help='independent structural consequence of E5 collapse (no driving)')
    a.add_argument('geometry');a.add_argument('--fields')
    s.add_parser('release-guard')
    a=p.parse_args()
    if a.cmd=='release-guard':print('{"status":"BLOCKER 001 / NO_GO","release":false}');return 3
    if a.cmd=='converge-h26':
        from converge_029 import converge
        x=converge(**{k:v for k,v in vars(a).items() if k!='cmd'})
    elif a.cmd=='converge-dated':
        from profile_029 import pipeline
        x=pipeline(**{k:v for k,v in vars(a).items() if k!='cmd'})
    elif a.cmd=='hydrate-dated':
        from label_cohort_029 import hydrate
        x=hydrate(**{k:v for k,v in vars(a).items() if k!='cmd'})
    elif a.cmd=='lookup-graphics':
        from label_cohort_029 import lookup
        x=lookup(**{k:v for k,v in vars(a).items() if k!='cmd'})
    elif a.cmd=='topology':
        from topology_acceptance_029 import examine
        x=examine(a.geometry,a.fields)
    elif a.cmd=='index-h26':x=build(a.repo,a.archive,a.geometry,a.bundle,a.edition,a.out)
    else:x=query(a.database,a.db_pin,a.edition,a.cmd=='source',a.key)
    print(enc(x).decode(),end='');return 0
if __name__=='__main__':
    try:sys.exit(cli())
    except (ValueError,KeyError,sqlite3.Error,OSError,IndexError,struct.error) as e:print('REFUSED:',str(e),file=sys.stderr);sys.exit(2)
