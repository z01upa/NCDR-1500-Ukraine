"""MAP FACTORY v2.2 LAB: compile, qualify and atomically admit detached resource generations.
No runnable image, OEM action, driving route or release operation exists here.
"""
import argparse, hashlib, json, re, sqlite3, subprocess, sys, tempfile, struct, zlib
from contextlib import closing
from pathlib import Path
from master_fields_027 import P, geo_info, module, must, pinned, review, sha

HOME=Path(__file__).resolve().parent.parent
for sibling in ('provider','navigation'):sys.path.insert(0,str(HOME/sibling))
from regional_session_027 import Bundle,pack,scan
from view_027 import View,render
TX=(P+'omega_absolute_026/completion/master/acceptance_store.py','0eeb2ac8c0df169ad8145a74f9668e869dbf09ff4e04013de3d81e2ee2657361')
FEA=(P+'omega_absolute_026/navigation/REGIONAL-STROKE-RECEIPTS.json','4c4e4e48a1ffdca51749d5be8d908ff0633ef85962df499f4481fe13416b911d')
def enc(o):return (json.dumps(o,ensure_ascii=False,separators=(',',':'),sort_keys=True)+'\n').encode()
def tx(base):return module('o26_lab_cas',pinned(base,TX))
def init_store(base,path):
    # O26 rollback-journal permits dirty-page spill to an exclusive writer lock on a
    # large packed edition. WAL retains reader snapshots without weakening FULL sync.
    with closing(tx(base).conn(path,True)) as db:
        must(db.execute('pragma journal_mode=WAL').fetchone()==('wal',),'WAL snapshot support required')
        must(db.execute('pragma synchronous').fetchone()==(2,),'FULL durability required')
def slot(profile):
    must(re.fullmatch(r'[a-z0-9-]+',profile),'invalid region');return 'detached-format-components/027/'+profile
def viewport(b,box,out=None):
    with b.open('FEA.VIEW') as i,b.open('FEA.CELLS') as f:
        v=View(i,f);must(v.pin==b.stat('FEA.CELLS')['sha256'],'viewport points to different physical cells')
        if box is None:
            _,_,_,_,_,box,_=v.rows[len(v.rows)//2]
        hits,info=v.query(box)
        if out:render(hits,box,out)
        h=hashlib.sha256()
        for owner,n,stroke in hits:h.update(enc([owner,n,stroke]))
        return dict(bbox=list(box),**info,hit_sequence_sha256=h.hexdigest(),native_Atlas=False)
def graphics(base,b):
    known='3c6a192f12e77573de0c98caf50bf6d56a068bd65ec5971d3d13069498e65a16' if b.profile=='h26' else json.loads(pinned(base,FEA).read_bytes())[b.profile]['detached_wire_sha256']
    must(b.stat('FEA.CELLS')['sha256']==known,'full detached strokes disagree with qualified reference')
    # Independently recover bboxes from the pinned physical cells. A self-consistently
    # rehashed but artificially small search envelope must not silently hide streets.
    with b.open('FEA.VIEW') as fi,b.open('FEA.CELLS') as fc:
        v=View(fi,fc);fc.seek(0);table=fc.read((v.w*v.h+1)*10);total=0
        for cell,off,sz,nraw,count,box,hashbytes in v.rows:
            a,raw,n=struct.unpack_from('>IIH',table,10*cell);end=struct.unpack_from('>I',table,10*cell+10)[0]
            must((off,sz,nraw,count)==(a,end-a,raw,n),'viewport points to foreign cell')
            fc.seek(off);buf=fc.read(sz);must(hashlib.sha256(buf).digest()==hashbytes,'viewport/cell storage mismatch')
            if sz!=raw:
                z=zlib.decompressobj();buf=z.decompress(buf,raw+1);must(z.eof and not z.unconsumed_tail and not z.unused_data,'cell size mismatch')
            must(len(buf)==30*count==raw,'unexpected cell expansion')
            xx=[];yy=[]
            for j in range(count):
                x,y=struct.unpack_from('>ii',buf,30*j+18);dx,dy=struct.unpack_from('>hh',buf,30*j+26)
                xx.extend((x,x+dx));yy.extend((y,y+dy))
            must((min(xx),min(yy),max(xx),max(yy))==box,'viewport extent disagrees with actual physical strokes')
            total+=count
    return dict(viewport(b,None),full_index_bounds_checked=len(v.rows),occupied_strokes_checked=total)
def audit(base,geo,root,pin):
    with Bundle(base,root,pin) as b:
        scanreport=scan(b)
        with b.open('MP0.BUILD') as f:mp=json.load(f)
        must((mp['layout'].upper(),mp['geometry_sha256'],mp['profile'])==(b.layout.upper(),b.geometry_sha256,b.profile)
             and mp['status']=='LAB_NON_DRIVABLE_DETACHED_FIELDS' and mp['drivable'] is False and mp['mp0_emitted'] is False and mp['native_permissions']==0,'foreign/inflated producer status')
        for name,key in [('S0.body','MP0.S0'),('S4.body','MP0.S4'),('S5.body','MP0.S5'),('slots.sqlite','MP0.SLOTS')]:
            must(mp['artifacts'][name]=={'bytes':b.stat(key)['size'],'sha256':b.stat(key)['sha256']},'MP0 fields from different producer manifest')
        fields=review(base,geo,b)
        growth=graphics(base,b)
        e={'profile':b.profile,'layout':b.layout,'edition_pin':pin,'real_s8':0,'physical_fields':fields,'viewport':growth,
           'members':len(scanreport['members']),'member_bytes':scanreport['bytes'],'native_acceptance':'NATIVE_ACCEPTANCE_UNVERIFIED',
           'OEM':'OEM_BLOCKED_EXTERNAL','physical':'PHYSICAL_NO_GO','release':False}
        must(b.profile!='h26' or 'S7.EDITION' in b.keys(),'H26 requires civic-to-S7 evidence')
        if 'S7.EDITION' in b.keys():e['civic_s7']=audit_civic(base,b)
        else:e['civic_s7']={'status':'WITHHELD: no independently qualified address-to-S7 crosswalk'}
        if 'NAV.LEDGER' in b.keys() or 'MP0.COPIES' in b.keys():
            from master_peers_027 import prove
            e['peers']=prove(base,geo,b)
        return e
def admit(base,geo,root,pin,database):
    r=audit(base,geo,root,pin)
    dbmod=tx(base);d=Path(root).resolve(strict=True)
    with closing(dbmod.conn(database)) as db:
        must(db.execute('pragma journal_mode').fetchone()==('wal',),'use an initialized v2.2 WAL lab store')
        proof=dbmod.file(d,'OFFLINE-EDITION.json')
        dbmod.activate(db,d,slot(r['profile']),pin,proof,dbmod.rows_map(proof.read_bytes()))
        state=dbmod.verify(db,slot(r['profile']),pin)
    return dict(scope='LAB',receipt=r,stored=state)
def verify_store(base,database,region,pin):
    m=tx(base)
    with closing(m.conn(database)) as db:
        db.execute('begin')
        must(db.execute('select pin from active where slot=?',(slot(region),)).fetchone()==(pin,),'stale active generation')
        return m.verify(db,slot(region),pin)
def twins(base,geo,a,x,b,y):
    m,n=(audit(base,geo,p,q) for p,q in ((a,x),(b,y)))
    must(m['profile']==n['profile'] and m['edition_pin']!=n['edition_pin'] and m['layout']!=n['layout'],'not independent layouts of same profile')
    for key in ('source_geometry_db_sha256','s0_points','physical_s5','unique_held','logical_field_sha256'):
        if key=='s0_points':continue # repeated nodes in a panel change with partitioning.
        must(m['physical_fields'][key]==n['physical_fields'][key],'logical mismatch: '+key)
    must(m['viewport']==n['viewport'],'different graphics readback')
    must(m.get('peers')==n.get('peers') and m['members']==n['members'],'different copy/semantic results or missing subscriber')
    if 'semantic_sha256' in m['civic_s7'] or 'semantic_sha256' in n['civic_s7']:
        must(m['civic_s7']['semantic_sha256']==n['civic_s7']['semantic_sha256'],'different logical street bindings')
    return {'profiles':[m,n],'physical_editions_differ':True,'logical_field_digest_equal':True,'same_diagnostic_viewport':True,'native_permissions':0,'release':False}
def run(script,*args):
    p=subprocess.run([sys.executable,'-B',str(script),*map(str,args)],check=True,stdout=subprocess.PIPE)
    return json.loads(p.stdout)
def build(base,geo,newroot,layout,archive=None,historical=None):
    """Produce private fields/graphics/physical search, in a new local directory, then re-open.
    Every stage uses an actual producer; a withheld branch has no substitute output.
    """
    base=Path(base).resolve(strict=True);geo=Path(geo).resolve(strict=True);w=Path(newroot)
    profile,gpin,_=geo_info(base,geo);must(layout in ('a','b'),'layout a/b')
    must(w.name.endswith('.NON_DRIVABLE'),'use a private .NON_DRIVABLE directory');w.mkdir(exist_ok=False)
    o26=base/P/'omega_absolute_026';m=w/'fields.NON_DRIVABLE'
    run(HOME/'mp0/scale_fields_027.py','build',base,geo,m,'--layout',layout)
    cells=w/'cells.NON_DRIVABLE';run(o26/'navigation/road_strokes.py','build',geo,cells,'--expect-sha',gpin)
    vr=w/'view.json';v=w/'VIEW.idx';vr.write_bytes(enc(run(HOME/'navigation/view_027.py','index',base,cells,v)))
    dst=w/'cohort.NON_DRIVABLE'
    from collect_027 import collect,collect_policy,collect_replica
    if profile=='h26' or historical is not None:
        must(archive is not None,'H26 requires the exact authorized H26 source crosswalk archive')
        c=w/'civic';s=w/'s7.NON_DRIVABLE';run(o26/'completion/resources/civic_wire_026.py',base,'build',archive,c,layout.upper())
        a=sha(m/'BUILD.json');cp=sha(c/'MANIFEST.json')
        run(HOME/'resources/civic_s7_027.py',base,'build','--archive',archive,'--historical',historical or geo,'--geometry',geo,'--civic',c,'--civic-pin',cp,'--mp0',m,'--mp0-pin',a,'--out',s)
        from collect_027 import collect
        measured={'mp0':a,'civic':cp,'s7':sha(s/'S7-EDITION.json'),'view':sha(vr)}
        cohort=collect(m,c,s,vr,v,cells/'TYPE20.NON_DRIVABLE.labparts',measured)
    else:
        # No H26 address witness belongs to a modern source. Bind physical MP0+graphics only.
        from collect_027 import collect
        cohort=collect(m,None,None,vr,v,cells/'TYPE20.NON_DRIVABLE.labparts',{'mp0':sha(m/'BUILD.json'),'view':sha(vr)})
    copies=w/'replicas.NON_DRIVABLE'
    run(HOME/'mp0/replica_fields_027.py','build',base,geo,m,copies)
    cohort=collect_replica(cohort,copies,sha(copies/'BUILD.json'))
    policy=w/'joint.json';ledger=w/'ledger.jsonl';cas=w/'policy-cas'
    policy.write_bytes(enc(run(o26/'completion/navigation/joint_rules_026.py',base,geo,'--private-ledger',ledger,'--private-store',cas)))
    cohort=collect_policy(cohort,policy,cas,sha(policy),ledger)
    pin=pack(base,dst,*cohort)
    r=audit(base,geo,dst,pin);(w/'LAB-RECEIPT.json').write_bytes(enc(r));return r
def assemble(base,geo,spec,out):
    """Re-use independently pinned producer editions; do not rebuild geometry to join consumers."""
    from collect_027 import collect, collect_policy, collect_replica
    q=json.loads(Path(spec).read_bytes());q=dict(q)
    replica=q.pop('replica',None);policy=q.pop('policy',None)
    cohort=collect(**q)
    if replica:cohort=collect_replica(cohort,**replica)
    if policy:cohort=collect_policy(cohort,**policy)
    must(Path(out).name.endswith('.NON_DRIVABLE'),'private lab-output suffix required')
    pin=pack(base,out,*cohort);return audit(base,geo,out,pin)
def from_source(base,source,region,work,layout,archive=None,historical=None):
    """Exactly pinned H26 XML / O25 regional windows PBF -> O23 index -> O25 geometry -> v2.2.
    The national parent is never silently replaced by a regional file; the exact bounded
    extract has its own pin and must be reproduced separately from the national source.
    """
    root=Path(base)/P;w=Path(work);must(w.name.endswith('.NON_DRIVABLE'),'private output suffix')
    w.mkdir(exist_ok=False)
    geometry=w/'qualified.sqlite'
    if region=='h26':
        must(sha(source)=='a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741','wrong historical H26 XML')
        master=root/'omega_absolute_025/master/master_cli.py'
        run(master,'source-import','--source',source,'--manifest',root/'omega_absolute_023/integration/H26-SOURCE-MANIFEST-023.json','--store',w/'H26.SOURCE.NON_DRIVABLE')
        ridx=run(master,'source-index',w/'H26.SOURCE.NON_DRIVABLE');index=Path(ridx['index'])
    else:
        must(region in json.loads(pinned(base,FEA).read_bytes()),'unknown qualified region')
        index=w/'windows.sqlite'
        run(root/'omega_absolute_023/road/osm_index_023.py',source,index,'10637d1d2c66cf2f01afc09493dc42e4c4e44341fbaabc51d0d3045885291552','--format','pbf')
    run(root/'omega_absolute_025/geometry/bench_geometry.py','--one',index,geometry,region)
    return build(base,geometry,w/'physical.NON_DRIVABLE',layout,archive,historical)
def audit_civic(base,b):
    from master_civic_027 import crosscheck
    return crosscheck(base,b)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('base',type=Path);s=p.add_subparsers(dest='op',required=True)
    q=s.add_parser('build');q.add_argument('geometry',type=Path);q.add_argument('new_root',type=Path);q.add_argument('--layout',choices=('a','b'),required=True);q.add_argument('--archive',type=Path);q.add_argument('--historical',type=Path)
    q=s.add_parser('source-build');q.add_argument('source',type=Path);q.add_argument('profile');q.add_argument('work',type=Path);q.add_argument('--layout',choices=('a','b'),required=True);q.add_argument('--archive',type=Path);q.add_argument('--historical',type=Path)
    q=s.add_parser('assemble');q.add_argument('geometry',type=Path);q.add_argument('producer_spec',type=Path);q.add_argument('output',type=Path)
    q=s.add_parser('audit');q.add_argument('geometry',type=Path);q.add_argument('edition',type=Path);q.add_argument('pin')
    q=s.add_parser('compare');q.add_argument('geometry',type=Path)
    for key in ('edition_a','pin_a','edition_b','pin_b'):q.add_argument(key)
    q=s.add_parser('view');q.add_argument('edition',type=Path);q.add_argument('pin');q.add_argument('box',nargs=4,type=int);q.add_argument('--png',type=Path)
    q=s.add_parser('street-view');q.add_argument('edition',type=Path);q.add_argument('pin');q.add_argument('city');q.add_argument('street');q.add_argument('--house');q.add_argument('--png',type=Path)
    q=s.add_parser('init');q.add_argument('database',type=Path)
    q=s.add_parser('admit');q.add_argument('geometry',type=Path);q.add_argument('edition',type=Path);q.add_argument('pin');q.add_argument('database',type=Path)
    q=s.add_parser('cache-admit');q.add_argument('geometry',type=Path);q.add_argument('edition',type=Path);q.add_argument('pin');q.add_argument('database',type=Path)
    q=s.add_parser('cache-read');q.add_argument('database',type=Path);q.add_argument('profile');q.add_argument('pin');q.add_argument('key');q.add_argument('offset',type=int);q.add_argument('size',type=int)
    q=s.add_parser('verify-active');q.add_argument('database',type=Path);q.add_argument('profile');q.add_argument('pin')
    s.add_parser('release-guard')
    a=p.parse_args();k=a.op
    if k=='release-guard':
        print('{"release":false,"physical":"PHYSICAL_NO_GO","native":"NATIVE_ACCEPTANCE_UNVERIFIED"}');return 3
    if k=='build':r=build(a.base,a.geometry,a.new_root,a.layout,a.archive,a.historical)
    elif k=='source-build':r=from_source(a.base,a.source,a.profile,a.work,a.layout,a.archive,a.historical)
    elif k=='assemble':r=assemble(a.base,a.geometry,a.producer_spec,a.output)
    elif k=='audit':r=audit(a.base,a.geometry,a.edition,a.pin)
    elif k=='compare':r=twins(a.base,a.geometry,a.edition_a,a.pin_a,a.edition_b,a.pin_b)
    elif k=='view':
        with Bundle(a.base,a.edition,a.pin) as b:r=viewport(b,a.box,a.png)
    elif k=='street-view':
        from master_civic_027 import search_view
        with Bundle(a.base,a.edition,a.pin) as b:r=search_view(a.base,b,a.city,a.street,a.house,a.png)
    elif k=='cache-admit':
        from component_cache_027 import install
        r=install(a.base,a.geometry,a.edition,a.pin,a.database)
    elif k=='cache-read':
        from component_cache_027 import slice_
        r=slice_(a.base,a.database,a.profile,a.pin,a.key,a.offset,a.size)
    elif k=='admit':r=admit(a.base,a.geometry,a.edition,a.pin,a.database)
    elif k=='init':
        init_store(a.base,a.database)
        r={'initialized':True}
    else:r=verify_store(a.base,a.database,a.profile,a.pin)
    print(json.dumps(r,ensure_ascii=False,sort_keys=True));return 0
if __name__=='__main__':
    try:sys.exit(main())
    except (ValueError,KeyError,sqlite3.Error,OSError,subprocess.CalledProcessError) as e:
        print('REFUSED: '+str(e),file=sys.stderr);sys.exit(2)
