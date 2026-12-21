"""Compile dated literal type195 LAB labels from actual O29 cross-resource slots after relocation.
Leaves base type20 and coarse type190 streams byte-identical; no OEM font or placement claim."""
import argparse, collections, contextlib, hashlib, json, shutil, sqlite3, struct, sys, tempfile, zlib
from pathlib import Path
import multiscale_029 as m

def build(repo,provider_dir,bundle,edition_pin,out):
    root=m.setup(repo);sys.path[:0]=[str(Path(provider_dir).resolve()),str(root/'map_factory_002')]
    from cross_resource_session_029 import modules,CrossResourceSession,at,term
    from h26_metric_readback import xy_section
    from viewer_028 import recs
    pv,_=modules(repo);need=m.need
    with pv.baseline(repo).Bundle(repo,bundle,edition_pin) as b,CrossResourceSession(repo,pv.Provider(b)) as s:
        need(set(('TYPED.FIELDS','RELOCATED.S7','S7.DIRECTORY','FEA','RD','CTY')).issubset(b.keys()) and 'MP0' not in b.keys(),'only partial dated master generations')
        bind=lambda key: b.bind(key).sha256
        with s.provider.open_member('FEA',bind('FEA')) as fh:original=fh.read()
        head=bytearray(original[:404]);ls=[struct.unpack_from('>19i',head,100+j*76) for j in range(4)]
        need(ls[1][10:13]==(1000,2000,5000) and not any(x[3] for x in s.fea.layers[1]),'wrong or already populated label grid')
        names=[];holds=collections.Counter()
        for i in range(s.count['RD']):
            own,attr,xx,yy,dx,dy,name=struct.unpack('<II4i36s',at(s.files['RD'],94+60*i,60))
            word=term(name);need(own<s.count['CTY'] and attr==0 and word and min(dx,dy)>=0 and all(32<=c<=126 for c in word),'unqualified RD literal')
            names.append(word)
        anchors={};src_records=0
        with s.provider.open_member('S7.DIRECTORY',bind('S7.DIRECTORY')) as f:catalog=json.loads(f.read())
        with tempfile.TemporaryDirectory() as tmp:
            dbp=Path(tmp)/'fields.sqlite'
            with s.provider.open_member('TYPED.FIELDS',bind('TYPED.FIELDS')) as f,dbp.open('xb') as o:shutil.copyfileobj(f,o,1<<20)
            with contextlib.closing(sqlite3.connect(dbp.resolve().as_uri()+'?mode=ro&immutable=1',uri=True)) as db,s.provider.open_member('RELOCATED.S7',bind('RELOCATED.S7')) as f:
                meta=dict(db.execute('select * from meta'));need(meta['layout']==b.layout and meta['scope']=='PARTIAL_NOT_MP0_NON_DRIVABLE','mixed partial fields')
                cursor=0;prev=-1
                for parcel,off,n in catalog:
                    need(n>0 and off==cursor and parcel>prev,'unqualified S7 cell');prev=parcel;data=f.read(7*n);cursor+=len(data);need(len(data)==7*n,'short S7')
                    n0,n2,s0,s2,span,types=db.execute('select n0,n2,s0,s2,span5,typebits from pages where parcel=?',(parcel,)).fetchone()
                    point=[xy_section(s0,n0,False),xy_section(s2,n2,True) if n2 else []]
                    prevslot=-1
                    for slot,attr,rid in struct.iter_unpack('<HBI',data):
                        need(attr==0 and 0<=rid<len(names) and prevslot<slot,'foreign name or noncanonical S7');prevslot=slot;src_records+=1
                        flags=struct.unpack_from('<H',types,2*slot)[0];a,e,metric=struct.unpack_from('<HHI',span,8*slot)
                        need(not flags&~0x3000 and metric>0,'unsupported physical span')
                        z=(*point[int(bool(flags&0x1000))][a],*point[int(bool(flags&0x2000))][e])
                        need(z[:2]!=z[2:],'collapsed physical label segment')
                        if rid not in anchors or z<anchors[rid]:anchors[rid]=z
                need(not f.read(1),'extra detached S7')
        ox,oy,endx,endy,dx,dy,nx,ny=ls[0][:8];need(dx==dy==512,'unexpected fine grid')
        def cell(x,y):
            need(ox<=x<=endx and oy<=y<=endy,'point outside fine grid');return (x-ox)//dx+nx*((y-oy)//dy)
        fields=collections.defaultdict(list);bycell=collections.defaultdict(list)
        for rid,z in anchors.items():bycell[cell(*z[:2])].append((rid,z))
        for ci,items in bycell.items():
            wire=s.fea.cell(0,ci);shapes={tuple(z) for z,lbl in recs(wire,s.fea.layers[0][ci][-1],0)}
            for rid,z in items:
                need(z in shapes,'named S5 span has no actual FEA line');label=names[rid];x,y=z[:2]
                if len(label)>34:holds['literal_exceeds_evidenced_34_octets']+=1;continue
                fields[ci].append((z,label,rid))
        holds['no_available_relocated_S7']=len(names)-len(anchors)
        # Label framing mirrors the pinned H26 literal format. Count/range checks from O28 frame().
        locations=collections.Counter();cat=bytearray(10*(nx*ny+1));payload=bytearray();a1,a2,a3=[l[-1] for l in ls[1:]];maxr,maxs=struct.unpack_from('>II',head,92)
        for ci in range(nx*ny):
            vals=sorted(fields.get(ci,()));rows=[]
            for z,label,rid in vals:
                x,y=z[:2];rows.append(struct.pack('>BBHiiiB',195,7,0,2,x,y,1)+label+b'\0'+struct.pack('>4i',x,y,x,y));locations[(ci,x,y,label)]+=1
            raw=b''.join(rows);comp=zlib.compress(raw,9) if raw else b'';comp=comp if len(comp)<len(raw) else raw
            need(len(raw)<=4_000_000 and len(vals)<=65535,'label cell capacity')
            struct.pack_into('>IIH',cat,ci*10,a1+len(cat)+len(payload),len(raw),len(vals));payload+=comp;maxr=max(maxr,len(raw));maxs=max(maxs,len(comp))
        a2new=a1+len(cat)+len(payload);struct.pack_into('>IIH',cat,10*nx*ny,a2new,0,0);delta=a2new-a2
        struct.pack_into('>II',head,92,maxr,maxs)
        struct.pack_into('>19i',head,176,ox,oy,endx,endy,dx,dy,nx,ny,0,*ls[1][9:18],a1)
        suffix=bytearray(original[a2:])
        for j in (2,3):
            oldat=ls[j][-1];n=ls[j][6]*ls[j][7]
            struct.pack_into('>I',head,100+76*j+72,oldat+delta)
            for i in range(n+1):
                index=oldat-a2+i*10;prev=struct.unpack_from('>I',suffix,index)[0];struct.pack_into('>I',suffix,index,prev+delta)
        m.proofwrite(out,bytes(head)+original[404:a1]+cat+payload+suffix)
        oh=m.pin(out);sha=hashlib.sha256()
        with m.reader(repo,out,oh) as (check,l,h):
            got=collections.Counter((ci,xy[0],xy[1],name.encode('ascii')) for ci,xy,name in m.records(check,l,1,1000))
            need(got==locations,'independent literal read mismatch')
            for scale in (2000,5000):need(not any(m.records(check,l,1,scale)),'unexpected scale visibility')
            for j in (0,2,3):
                need(len(check.layers[j])==len(s.fea.layers[j]),'unexpected change in nonlabel grid')
                for i,(one,two) in enumerate(zip(check.layers[j],s.fea.layers[j])):
                    need(one[1:]==two[1:] and (not one[3] or check.cell(j,i)==s.fea.cell(j,i)),'unexpected change in nonlabel layer')
            for (ci,x,y,name),n in sorted(got.items()):sha.update(struct.pack('>IiiII',ci,x,y,n,len(name))+name)
        return dict(profile=meta['profile'],layout=b.layout,geometry_sha256=meta['geometry'],source_edition=edition_pin,source_fea_sha256=bind('FEA'),result_fea_sha256=oh,physical_rd=len(names),relocated_s7_read=src_records,admitted_literal_labels=sum(locations.values()),physical_label_cells=len(fields),holds=dict(holds),canonical_literal_anchor_sha256=sha.hexdigest(),source_pins={k:bind(k) for k in ('RD','RELOCATED.S7','S7.DIRECTORY','TYPED.FIELDS')},base_nonlabel_cells_unchanged=True,scope='Selected source-confirmed literal ASCII wire names at one existing physical endpoint per qualified RD. Authored label placement, not evidence for native font, selector policy, administrative anchor or navigation.',native_acceptance=False,permissions=0,real_s8=0)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('repo','provider_dir','bundle','edition_pin','out'):p.add_argument(k)
    print(json.dumps(build(**vars(p.parse_args())),sort_keys=True,indent=2))
