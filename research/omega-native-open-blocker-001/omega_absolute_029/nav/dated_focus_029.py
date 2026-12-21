"""Consume one real, published LAB edition's CT/CL/RT/RL, detached relocated S7, typed S5/coordinates and FEA.
Nothing here constructs a dated MP0, routes or OEM label. No private search sidecar required for physical wire text.
"""
import collections,contextlib,hashlib,json,sqlite3,struct,sys,tempfile,shutil
from pathlib import Path
import multiscale_029 as m
def focus(repo,sv,bundle,entry,city,street):
    from cross_resource_session_029 import at,term
    r=m.setup(repo);sys.path.insert(0,str(r/'map_factory_002'))
    from h26_metric_readback import xy_section
    need=m.need; p=sv.provider;fea=bundle.bind('FEA')
    need(fea.sha256==entry['fea_sha256'] and m.pin(entry['fea'])==fea.sha256,'different registered FEA')
    if not street:
        # Literal, exact CT/CL and CTY ownership; bounds come only from physical RD records of this owner.
        name=city.strip().upper().encode('ascii')
        ix=sv._walk('CT',94,sv.count['CT'],sv.count['CL'],name);need(ix is not None,'unknown civic owner')
        cid,value,off=struct.unpack('<I36sI',at(sv.files['CL'],94+44*ix,44));need(term(value)==name and cid<sv.count['CTY'],'city term is not an exact physical match')
        owner,pad,txt,tail=struct.unpack('<I30s76s68s',at(sv.files['CTY'],94+178*cid,178));need(owner==cid and not any(pad+tail) and term(txt)==name,'CT/CTY difference')
        nr=0;box=None
        for i in range(sv.count['RD']):
            own,suf,x,y,dx,dy,word=struct.unpack('<II4i36s',at(sv.files['RD'],94+60*i,60))
            if own==cid:
                need(dx>=0 and dy>=0,'bad road extent');nr+=1
                z=(x,y,x+dx,y+dy);box=z if box is None else tuple(f(a,b) for f,a,b in zip((min,min,max,max),box,z))
        need(nr,'no physical roads in domain')
        return ((box[0]+box[2])/2,(box[1]+box[3])/2),dict(city=city.upper(),cty=cid,rd_rows=nr,scope='extent of physically indexed roads, not municipal boundary',edition_sha256=p.pin),None
    hit=sv.civic(city,street);need(hit,'no exact physical city/street pair')
    dirs=bundle.bind('S7.DIRECTORY');slots=bundle.bind('RELOCATED.S7');sb=bundle.bind('TYPED.FIELDS')
    with p.open_member('S7.DIRECTORY',dirs.sha256) as f:catalog=json.loads(f.read())
    wanted=collections.Counter();placements=0;bound=0;last=-1;cursor=0
    # Materialize only the immutable SQLite member from the packed edition to enable its indexed page access;
    # the physical FEA is never rendered from this auxiliary database.
    with tempfile.TemporaryDirectory() as t:
        dbpath=Path(t)/'typed.sqlite'
        with p.open_member('TYPED.FIELDS',sb.sha256) as f,dbpath.open('xb') as out:shutil.copyfileobj(f,out,1<<20)
        with contextlib.closing(sqlite3.connect(dbpath.resolve().as_uri()+'?mode=ro&immutable=1',uri=True)) as db,p.open_member('RELOCATED.S7',slots.sha256) as s7:
            meta=dict(db.execute('select * from meta'));need(meta['layout']==bundle.layout and meta['scope']=='PARTIAL_NOT_MP0_NON_DRIVABLE','not the declared partial fields edition')
            for pi,start,n in catalog:
                need(pi>last and n>0 and start==cursor,'wrong detached directory');last=pi;buf=s7.read(7*n);need(len(buf)==7*n,'short S7 body');cursor+=len(buf)
                matching=[slot for slot,tag,rid in struct.iter_unpack('<HBI',buf) if rid==hit['rd'] and tag==0]
                if not matching:continue
                n0,n2,s0,s2,sp,bits=db.execute('select n0,n2,s0,s2,span5,typebits from pages where parcel=?',(pi,)).fetchone()
                coords=[xy_section(s0,n0,False),xy_section(s2,n2,True) if n2 else []]
                for slot in matching:
                    a,b,metric=struct.unpack_from('<HHI',sp,slot*8);flags=struct.unpack_from('<H',bits,slot*2)[0]
                    need(metric>0 and not(flags&~0x3000),'partial field mismatch');placements+=1
                    if flags&0x1000:continue
                    first,lastpt=coords[0][a],coords[int(bool(flags&0x2000))][b];wanted[tuple((*first,*lastpt))]+=1;bound+=1
            need(not s7.read(1) and wanted,'no complete visible physical road witnesses')
    cellmap=collections.defaultdict(set);observed=collections.Counter();refs=[]
    for z in wanted:cellmap[sv._cell(0,z[0],z[1])].add(z)
    for ix,coords in sorted(cellmap.items()):
        body=sv.fea.cell(0,ix)
        for i,row in enumerate(m.SH.iter_unpack(body)):
            typ,fl,sub,count,x,y,mask,nul,ax,ay,dx,dy=row;need((typ,fl,sub,count,mask,nul,x,y)==(20,0,0,2,1,0,ax,ay),'unexpected physical FEA')
            z=x,y,x+dx,y+dy
            if z in coords:observed[z]+=1;refs.append([0,ix,i,*z])
    need(all(observed[z]>=n for z,n in wanted.items()),'physical stroke missing from FEA')
    coords=[(z[0],z[1]) for z in wanted]+[(z[2],z[3]) for z in wanted];xs,ys=zip(*coords)
    return ((min(xs)+max(xs))/2,(min(ys)+max(ys))/2),dict(city=hit['city'],street=hit['street'],rd=hit['rd'],edition_sha256=p.pin,selected_physical_s7=placements,deduplicated_owner_spans=bound,source_s7_sha256=slots.sha256,geometry_witnesses=len(refs),fea_label_witnesses=0,complete_dated_mp0=False,native=False),dict(geometry_witnesses=refs,label_witnesses=[],label=hit['city']+' / '+hit['street'])
