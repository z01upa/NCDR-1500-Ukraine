"""Independent offline admission for complete H26-family LAB files. No media/release operations."""
import argparse, collections, hashlib, importlib.util, json, math, os, sqlite3, struct, sys, time, zipfile, zlib
from contextlib import closing
from pathlib import Path
P=Path('research/omega-native-open-blocker-001')
S=Path(__file__).resolve().parent.parent
ARCH='a5ffd7ad'  # full pin taken only from the frozen, versioned O26 manifest below
CROSS='1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7'
FIELD='2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f'
PREVIOUS='0ad6479461e0f8087d3962e3d434f8293cfe872d6dd7cbcf2708cdfc49a1bda3'
def check(ok,msg):
    if not ok: raise ValueError(msg)
def enc(x):return (json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':'))+'\n').encode()
def digest(b):return hashlib.sha256(b).hexdigest()
def sh(p):
    with open(p,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def mod(n,p,h=None):
    p=Path(p);check(h is None or sh(p)==h,'baseline dependency changed: '+p.name)
    s=importlib.util.spec_from_file_location(n,p);m=importlib.util.module_from_spec(s);sys.modules[n]=m;s.loader.exec_module(m);return m
def archive_pin(base):
    c=Path(base)/P/'omega_absolute_011/resources/author_address_index_011.py'
    # Retrieve the pinned archive constant without executing the module.
    import ast
    vals=[ast.literal_eval(i.value) for i in ast.parse(c.read_text()).body if isinstance(i,ast.Assign) and any(isinstance(k,ast.Name) and k.id=='H26' for k in i.targets)]
    check(len(vals)==1 and vals[0].startswith(ARCH) and len(vals[0])==64,'unrecognized reference archive');return vals[0]
def import_reader(base):
    return mod('o28_mf002_verifier',base/P/'map_factory_002/h26_metric_readback.py','af03b278333fe65f4ec8d5b293e950205f21cbde8036b2dede922ce299d9a80d')
def catalog(blob):
    check(len(blob)>=114,'incomplete MP0');n=struct.unpack_from('<I',blob,86)[0]
    check(0<n<=128 and 114+28*n<len(blob),'MP0 catalogue count/extent')
    rows=[struct.unpack_from('<4iI2H',blob,114+i*24) for i in range(n)]
    order=sorted(range(n),key=lambda i:rows[i][4])
    at=114+28*n
    for i in order:
        *_,off,r,z=rows[i];check(off==at and 46<=r<=65535 and 0<z<=r,'gapped/overlapping catalogue');at+=z
    check(at==len(blob),'catalogue EOF');return rows
def page(blob,row):
    *_,o,r,z=row;b=blob[o:o+z]
    if r==z:return b
    uz=zlib.decompressobj();u=uz.decompress(b,r+1)
    check(uz.eof and not uz.unconsumed_tail and not uz.unused_data and len(u)==r,'parcel expansion');return u
def scale(e):q,r=divmod(e,100);return q+int(r>50 or (r==50 and q%2))
def measured(a,b):
    x,y=a;u,v=b;rad=math.pi/18000000
    return math.floor(math.hypot((x-u)*math.cos(((y+v)//2)*rad)*6378137,(y-v)*6356752.3)*rad*3937/1200+0.5)
def mp0(base,archive,geo,f):
    """Match every physical edge against qualified source IDs, S4/S2 locality, metric and RD.
    Delta-run segmentation may change. Changed slot ordering needs its own explicit crosswalk."""
    src=Path(base)/P/'map_factory_002/H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab'
    check(sh(src)==FIELD and sh(archive)==archive_pin(base),'strict reference archive changed')
    strict=src.read_bytes();actual=Path(f).read_bytes();ra,rb=catalog(strict),catalog(actual)
    check(len(ra)==len(rb) and strict[:114]==actual[:114],'strict control header or parcel count mismatch')
    check(strict[114+24*len(ra):114+28*len(ra)]==actual[114+24*len(rb):114+28*len(rb)],'auxiliary catalog changed')
    with zipfile.ZipFile(archive) as z:cw=z.read('FINAL-CROSSWALK.private.json')
    check(digest(cw)==CROSS,'crosswalk input pin mismatch')
    rows=json.loads(cw)['records']; del cw
    gpin=sh(geo);gref=json.loads((base/P/'omega_absolute_025/geometry/H26-TWIN-BUILDS.json').read_bytes())
    check(gpin in {run['sqlite_sha256'] for run in gref['h26']['runs']},'requires exact historical geometry, not a dated extract')
    with closing(sqlite3.connect(Path(geo).resolve().as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
        pts={r[0]:(scale(r[1]),scale(r[2])) for r in db.execute('select id,x,y from points')}
    # The historical crosswalk is authoritative for logical occurrences, not all source roads.
    per=collections.defaultdict(dict)
    for w,seq,a,b,forward,home0,home1,cp in rows:
        ns=sorted((a,b))
        for pi,slot,x,y in cp:
            check(slot not in per[pi],'duplicate physical source key');per[pi][slot]=(w,seq,pts[ns[0]],pts[ns[1]],x,y)
    read=import_reader(base);rawhash=hashlib.sha256();rds=collections.Counter();edgecount=0;names=0;strokes=collections.Counter();anchor={}
    for pi,(a,b) in enumerate(zip(ra,rb,strict=True)):
        ar,br=page(strict,a),page(actual,b)
        check(a[:4]==b[:4],'logical parcel envelope mismatch')
        ref=read.parse_parcel(ar,(a[4],a[5],a[6]),a[:4],2976)
        p=read.parse_parcel(br,(b[4],b[5],b[6]),b[:4],2976)
        check((ref.positions,ref.foreign,ref.edges,ref.names)==(p.positions,p.foreign,p.edges,p.names) and
              [(k,tuple(v.items())) for k,v in ref.heads.items()]==[(k,tuple(v.items())) for k,v in p.heads.items()], 'changed actual logical fields or incidence order')
        # Only after equality of decoded records may we canonicalize their serialization to the reference runs.
        rawhash.update(struct.pack('<II',pi,len(ar)));rawhash.update(ar)
        check(len(p.edges)==len(per[pi]),'incomplete physical crosswalk')
        for slot,e in enumerate(p.edges):
            w,seq,aa,bb,x,y=per[pi][slot]
            check(tuple(map(tuple,(x,y)))==e.ends,'physical locality or typed end changed')
            ends=[(p.foreign if foreign else p.positions)[k] for foreign,k in e.ends]
            check(ends==[aa,bb] and e.length==measured(aa,bb),'source coordinate or metric disagrees')
            xy=(*aa,*bb);strokes[xy]+=1
            if slot in p.names:
                rid=p.names[slot]
                if rid not in anchor or xy<anchor[rid]:anchor[rid]=xy
        rds.update(p.names.values());edgecount+=len(p.edges);names+=len(p.names)
    return dict(profile='historical-h26',mp0_pin=digest(actual),source_geometry_pin=gpin,crosswalk_pin=CROSS,parcels=len(ra),logical_occurrences=len(rows),
                physical_s5_verified=edgecount,s7_verified=names,source_snapped_end_occurrences=2*edgecount,
                historical_reciprocal_pairs=sum(len(r[-1])==2 for r in rows),native_interparcel_transitions=0,
                logical_page_sha256=rawhash.hexdigest(),rd_s7_counts_sha256=digest(enc(sorted(rds.items()))),
                physical_catalogue_sha256=digest(actual[114:114+28*len(rb)]),native_accepted=False),rds,strokes,anchor
def search_files(base,provider,pins,rds,rdrows,common):
    r=mod('o28_mf018_search',base/P/'omega_absolute_018/resources/search_read_018.py','7afe99247006327781f5fc8e82850c2a01f45797eaa0700b47debcaee8a7ddba')
    host={};logical={}
    for k,kind in {'CT':20,'CL':19,'RT':22,'RL':21}.items():
        with provider.open_zip1(k,expected_sha256=pins[k]) as f:
            check(94<=f.size<=2<<20,'unbounded lab civic member')
            whole=f.read(f.size);check(len(whole)==f.size and not f.read(1),'short zip logical member')
        typ,n,extent=struct.unpack_from('<HII',whole,84);check(typ==kind and extent==len(whole),'typed role or extent mismatch')
        host[k]=(whole[:84],n,whole[94:]);logical[k]=digest(whole)
    check({v[0] for v in host.values()}=={common},'different civic prefixes')
    ct,cl,rt,rl=[host[k][2] for k in ('CT','CL','RT','RL')]
    city=list(struct.iter_unpack('<I36sI',cl));roads=list(struct.iter_unpack('<I3x46s8x',rl))
    check(len(city)==host['CL'][1] and len(roads)==host['RL'][1] and host['CT'][1]*14==len(ct) and not host['RT'][1],'structural search count mismatch')
    def slot(s):
        a,_,b=s.partition(b'\0');check(a and not any(b),'invalid fixed search label');return a
    cn=tuple(slot(s) for _,s,_ in city);tt=r.trie_read(ct,cn)
    offsets=[];names={};owned=set();covered=set()
    for i,(cid,cs,off) in enumerate(city):
        check(r.lookup(tt,cn,slot(cs),exact=True)==(i,),'unreachable city')
        lo,hi,n=struct.unpack_from('<III',rt,off);check(lo<=hi<len(roads),'unmapped RL bounds')
        to=off+12+n*14;check(to<=len(rt),'RT extent outside file');offsets.append((off,to))
        rr=roads[lo:hi+1];lbl=tuple(slot(s) for _,s in rr);qq=r.trie_read(rt[off+12:to],lbl)
        for j,(rid,s) in enumerate(rr):
            check(j in r.lookup(qq,lbl,lbl[j],exact=True) and rid not in owned and lo+j not in covered and rid in rds and rid in rdrows,'bad RT/RL/S7 link or missing name')
            owner,orig=rdrows[rid]
            check(owner==cid and orig==slot(s),'physical RL and independent RD owner/name differ')
            names[rid]=(slot(cs),slot(s));owned.add(rid);covered.add(lo+j)
    check(owned==rds.keys() and len(covered)==len(roads),'RD/S7 physical coverage mismatch')
    cursor=0
    for a,b in sorted(offsets):
        check(a==cursor and a<b,'RT gapped or overlapping city blocks');cursor=b
    check(cursor==len(rt),'RT trailing unused records')
    return dict(physical_cities=len(city),checked_rd_names=len(roads),checked_s7_references=sum(rds.values()),wire_logical_sha256=logical,
                logical_membership_sha256=digest(enc(sorted((rid,c.decode('ascii'),n.decode('ascii')) for rid,(c,n) in names.items())))),names
def fea_stream(base,provider,pins,strokes,anchor,rdrows):
    """Independent full cell scan; validate against geometry actually decoded out of MP0."""
    expected={k:(v[:2],rdrows[k][1]) for k,v in anchor.items() if len(rdrows[k][1])<=34 and all(32<=c<=126 for c in rdrows[k][1])}
    remaining=collections.Counter((x,y,n) for (x,y),n in expected.values())
    check(all(len(n)>0 for _,n in expected.values()),'empty FEA labels')
    counts=[];cellhits=[];seen=collections.Counter();labelpos=[];level_scales=[];hcanon=hashlib.sha256()
    with provider.open_member('FEA',pins['FEA']) as f:
        size=provider.bundle.stat('FEA')['size'];head=f.read(404)
        check(len(head)==404 and not any(head[:88]) and struct.unpack_from('>I',head,88)[0]==4,'FEA unexpected lab framing')
        topraw=topstored=0;cursor=404
        for level in range(4):
            x,y,X,Y,dx,dy,nx,ny,z,ns,*tail=struct.unpack_from('>19i',head,100+76*level)
            n=nx*ny;check(0<n<=500000 and dx>1 and dy>1 and tail[-1]==cursor and X==x+dx*nx-1 and Y==y+dy*ny-1 and 1<=ns<=4,'FEA inconsistent grid')
            level_scales.append(tail[:ns]);f.seek(cursor);table=f.read((n+1)*10);check(len(table)==(n+1)*10,'FEA missing cell directory')
            cursor+=len(table);num=occupied=0
            for j in range(n):
                off,raw,cnt=struct.unpack_from('>IIH',table,j*10);end=struct.unpack_from('>I',table,(j+1)*10)[0];sz=end-off
                check(off==cursor and 0<=sz<=raw<=4<<20 and end<=size,'FEA cell extent mismatch')
                check(bool(cnt)==bool(raw)==bool(sz),'FEA empty cell mismatch');cursor=end
                if not cnt:continue
                num+=cnt;occupied+=1;topraw=max(topraw,raw);topstored=max(topstored,sz);p=f.read(sz);check(len(p)==sz,'FEA data EOF')
                if raw!=sz:
                    dec=zlib.decompressobj();p=dec.decompress(p,raw+1);check(dec.eof and not dec.unused_data and not dec.unconsumed_tail,'FEA invalid packed cell')
                check(len(p)==raw,'FEA cell decoded extent');at=0
                for ord_ in range(cnt):
                    if level==0:
                        typ,v,q,a,xx,yy,v1,v2,xx1,yy1,s,t=struct.unpack_from('>BBHiiiBBiihh',p,at);at+=30
                        check((typ,v,q,a,v1,v2)==(20,0,0,2,1,0) and (xx,yy)==(xx1,yy1),'FEA invalid type20 layout')
                        seen[xx,yy,xx+s,yy+t]+=1
                    elif level==1:
                        typ,v,q,a,xx,yy,v1=struct.unpack_from('>BBHiiiB',p,at);stop=p.index(b'\0',at+17);name=p[at+17:stop]
                        check((typ,v,q,a,v1)==(195,7,0,2,1) and 1<=len(name)<=34 and struct.unpack_from('>iiii',p,stop+1)==(xx,yy,xx,yy),'FEA invalid type195 anchor')
                        key=(xx,yy,name);check(remaining[key]>0,'unwitnessed FEA name/anchor');remaining[key]-=1;at=stop+17
                        labelpos.append((xx,yy,name,j,ord_))
                    else:raise ValueError('unsupported coarse records on held levels')
                    check((yy-y)//dy*nx+(xx-x)//dx==j and x<=xx<=X and y<=yy<=Y,'record not owned by physical cell')
                check(at==len(p),'FEA extra cell records')
            check(struct.unpack_from('>IIH',table,10*n)==(cursor,0,0),'FEA invalid sentinel');counts.append(num);cellhits.append(occupied)
        check(cursor==size and not f.read(1) and (topraw,topstored)==struct.unpack_from('>II',head,92),'FEA sizes/tail')
    check(not any(remaining.values()) and seen==strokes,'FEA omits or adds street anchors/stroke geometries')
    for key,k in sorted(seen.items()):hcanon.update(struct.pack('<iiiiI',*key,k))
    return dict(level_records=counts,occupied_cells=cellhits,physical_strokes=sum(seen.values()),physical_labels=len(labelpos),
                label_held=len(anchor)-len(labelpos),scale_keys=level_scales,stroke_multiset_sha256=hcanon.hexdigest(),native_atlas=False),labelpos
ROLES=('CT','CL','RT','RL','RD','CTY')
def provider_mod(base):
    sys.path.insert(0,str(S/'provider'));import resource_provider_028 as v
    return v,v.baseline(base)
def assemble(base,geo,archive,road,search,fea,fi,out):
    v,reg=provider_mod(base); members={}
    files={'MP0':road,'FEA':fea,'FEA.INDEX':fi,'SEARCH':search/'SEARCH.json'}
    for role in ROLES:files[role]=search/(role+'.NON_DRIVABLE.'+('raw' if role=='RD' else 'zip1'))
    m=json.loads(files['SEARCH'].read_bytes()); fm=json.loads(fi.read_bytes())
    check(m['mp0_sha256']==sh(road)==fm['mp0_sha256'] and sh(fea)==fm['fea_sha256'],'mixed component generations')
    check(out.name.endswith('.NON_DRIVABLE') and not out.exists(),'private fresh output required')
    for k,p in files.items():
        h=sh(p);size=p.stat().st_size
        if k in ROLES:check(m['files'][p.name]=={'sha256':h,'bytes':size},'search descriptor length/pin differs')
        members[k]=(p,size,h)
    return reg.pack(base,out,'historical-h26',sh(geo),m['layout'],members)
def independent(base,archive,geo,bundle,pin,query=None):
    from tempfile import TemporaryDirectory
    v,reg=provider_mod(base)
    with reg.Bundle(base,bundle,pin) as b:
        check(set(b.keys())==set(ROLES)|{'MP0','FEA','FEA.INDEX','SEARCH'} and b.profile=='historical-h26' and b.layout in ('a','b') and b.geometry_sha256==sh(geo),'missing or unknown component/edition')
        r=v.Provider(b);hs={k:b.stat(k)['sha256'] for k in b.keys()}; l=b.layout
        def small(k,cap):
            check(b.stat(k)['size']<=cap,'oversized member')
            with r.open_member(k,hs[k]) as f:return f.read(b.stat(k)['size'])
        sm=json.loads(small('SEARCH',65536));fm=json.loads(small('FEA.INDEX',2<<20))
        check(sm['schema']=='omega028/physical-search-v1' and sm['mp0_sha256']==fm['mp0_sha256']==hs['MP0'] and fm['fea_sha256']==hs['FEA'] and fm['schema']=='o28/held-fea-from-physical-mp0/1' and sm['source_sha256']==archive_pin(base) and sm['layout']==l,'foreign producer lineage')
        check(sm['native'] is False and sm['route_target'] is False and sm['real_s8']==0 and fm['permissions_added']==fm['real_s8']==0 and fm['oem_accepted'] is False and fm['native_atlas'] is False and sm['disposition']=='BLOCKER 001 / NO_GO','invalid readiness/permissions promotion')
        for witness in (sm,fm):
            check(all(witness.get(k,0)==0 for k in ('native_interparcel_transitions','native_permissions','new_permissions','real_s8')) and not any(witness.get(k,False) for k in ('drivable','release_allowed','oem_accepted','native_atlas','native')), 'unsupported topological transition or readiness claim')
        for k in ROLES:
            name=k+'.NON_DRIVABLE.'+('raw' if k=='RD' else 'zip1')
            check(sm['files'].get(name)=={'sha256':hs[k],'bytes':b.stat(k)['size']},'mixed resource generations')
        pm=r.open_mp0('MP0',expected_sha256=hs['MP0'],rd_count=2976).audit()
        with TemporaryDirectory() as tmp:
            f=Path(tmp)/'member';f.write_bytes(small('MP0',8<<20));m,rds,strokes,anchor=mp0(base,archive,geo,f)
        check(m['parcels']==pm['pages'] and m['physical_s5_verified']==pm['section_counts'][5] and m['s7_verified']==pm['section_counts'][7],'independent parsers disagree')
        rr=small('RD',1<<20)
        with zipfile.ZipFile(archive) as z:
            src_rd=z.read('disabled/DUAL.NON_DRIVABLE.rdlogical'); src_cty=z.read('disabled/DUAL.NON_DRIVABLE.cty.zip1lab')
        check(rr[:84]==('LAB NON_DRIVABLE'.encode().ljust(16,b'\0')+b'H26 SEARCH 028'.ljust(16,b'\0')+('G'+hs['MP0'][:13]).encode().ljust(16,b'\0')+('LAYOUT '+l).encode().ljust(16,b'\0')+b'NO-OEM-VERSION'.ljust(16,b'\0')+bytes(4)) and rr[84:]==src_rd[84:] and (fm['rd_sha256'],fm.get('search_manifest_sha256'))==(hs['RD'],hs['SEARCH']),'RD ordinary payload or physical generation differs')
        rdrows={i:(c,n.partition(b'\0')[0]) for i,(c,w,x,y,dx,dy,n) in enumerate(struct.iter_unpack('<II4i36s',rr[94:]))}
        sp=mod('o28_cty_zip',base/P/'omega_absolute_018/resources/search_read_018.py','7afe99247006327781f5fc8e82850c2a01f45797eaa0700b47debcaee8a7ddba')
        with r.open_zip1('CTY',expected_sha256=hs['CTY']) as ct:
            c=ct.read(ct.size);check(c[:84]==rr[:84] and c[84:]==sp.unpack_physical(src_cty)[0][84:],'CTY wrong owner edition or payload')
        q,names=search_files(base,r,hs,rds,rdrows,rr[:84])
        g,positions=fea_stream(base,r,hs,strokes,anchor,rdrows)
        # Rejoin all emitted label ordinals via S7 -> RD key, rather than trusting a label-count comparison.
        by={(cx,ord_):(x,y,text) for x,y,text,cx,ord_ in positions};matched=set(); used=set()
        for entry in fm['search']:
            rd=entry['rd'];pos=(entry['cell'],entry['ordinal']);want=(anchor[rd][0],anchor[rd][1],rdrows[rd][1])
            check(rd not in matched and pos not in used and by.get(pos)==want and entry['anchor']==list(want[:2]) and entry['name'].encode()==want[2] and entry['cty']==rdrows[rd][0],'FEA index -> wrong physical label or RD');matched.add(rd);used.add(pos)
        check(used==set(by),'missing FEA search dependency')
        result=dict(release=False,physical='PHYSICAL_NO_GO',oem='BLOCKED_EXTERNAL',layout=l,pack_pin=pin,profile=b.profile,mp0=m,zip1_search=q,fea=g,
                    physical_rd_to_label=len(matched),complete_lab_roles=sorted([*ROLES,'MP0','FEA']),native_accepted_roles=[],
                    physical_member_count=len(b.keys()),physical_member_bytes=sum(b.stat(k)['size'] for k in b.keys()),asset_pins=hs,
                    provider_mp0_readback=pm)
        if query:
            city,name=query; found=sorted(rd for rd,cn in names.items() if cn==(city.encode('ascii'),name.encode('ascii')))
            result['query']={'city':city,'street':name,'RD':found,'physical_S7_hits':sum(rds[k] for k in found),'graphic_labels':[dict(rd=k,xy=list(anchor[k][:2])) for k in found if k in matched],
                             'route_endpoint':False}
        return result
def compare(a,b):
    check(a['layout']!=b['layout'] and a['pack_pin']!=b['pack_pin'] and a['mp0']['mp0_pin']!=b['mp0']['mp0_pin'] and a['mp0']['physical_catalogue_sha256']!=b['mp0']['physical_catalogue_sha256'],'not physical edition twins')
    for k in ('source_geometry_pin','crosswalk_pin','logical_page_sha256','rd_s7_counts_sha256','physical_s5_verified','s7_verified','historical_reciprocal_pairs'):
        check(a['mp0'][k]==b['mp0'][k],'logical MP0 mismatch')
    check(a['fea']==b['fea'] and a['zip1_search']['logical_membership_sha256']==b['zip1_search']['logical_membership_sha256'] and a['physical_rd_to_label']==b['physical_rd_to_label'],'graphics or search differs')
    return {'layouts':[a['layout'],b['layout']],'edition_pins':[a['pack_pin'],b['pack_pin']],'different_mp0_storage':True,'same_logical_map':True,'same_search':True,'same_graphics':True,'native':False}
def admit(base,archive,geo,bundle,pin,dbp):
    results=independent(base,archive,geo,bundle,pin)
    m=mod('o28_cas',base/P/'omega_absolute_026/completion/master/acceptance_store.py','0eeb2ac8c0df169ad8145a74f9668e869dbf09ff4e04013de3d81e2ee2657361')
    root=Path(bundle).resolve(strict=True);slot=m.MAP+'/028/full-h26-lab'
    if not dbp.exists():
        with closing(m.conn(dbp,True)) as db:check(db.execute('pragma journal_mode=WAL').fetchone()==('wal',),'WAL unavailable')
    with closing(m.conn(dbp)) as db:
        check(db.execute('pragma journal_mode').fetchone()==('wal',),'expected WAL')
        mf=m.file(root,'OFFLINE-EDITION.json')
        m.activate(db,root,slot,pin,mf,m.rows_map(mf.read_bytes()));active=m.verify(db,slot,pin)
    return {'LAB_active_generation':pin,'store':active,'physical':'PHYSICAL_NO_GO','native_criteria_promoted':0}
def cli():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('repo',type=Path);s=p.add_subparsers(dest='op',required=True)
    for key,args in {'assemble':'archive geo road search fea fi out','admit':'archive geo bundle pin database','verify':'archive geo bundle pin','street':'archive geo bundle pin city name','compare':'archive geo root_a pin_a root_b pin_b','release-guard':''}.items():
        q=s.add_parser(key)
        for a in args.split():q.add_argument(a,type=str if a.startswith('pin') or a in ('city','name') else Path)
    a=p.parse_args();b=a.repo.resolve()
    if a.op=='release-guard':print('{"release":false,"status":"BLOCKER 001 / NO_GO"}');return 3
    if a.op=='assemble':v={'edition_pin':assemble(b,a.geo,a.archive,a.road,a.search,a.fea,a.fi,a.out),'status':'ASSEMBLED_NOT_ACCEPTED'}
    elif a.op=='admit':v=admit(b,a.archive,a.geo,a.bundle,a.pin,a.database)
    elif a.op=='compare':v=compare(independent(b,a.archive,a.geo,a.root_a,a.pin_a),independent(b,a.archive,a.geo,a.root_b,a.pin_b))
    else:v=independent(b,a.archive,a.geo,a.bundle,a.pin,(a.city,a.name) if a.op=='street' else None)
    print(enc(v).decode(),end='');return 0
if __name__=='__main__':
    try:sys.exit(cli())
    except (ValueError,KeyError,IndexError,struct.error,OSError,zlib.error) as ex:print('REFUSED: '+str(ex),file=sys.stderr);sys.exit(2)
