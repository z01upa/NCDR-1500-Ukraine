"""Full, pinned historical H26 LAB *structural* compiler. No installable output.

The crosswalk and O27 fields are authoritative for typed positions and length. Only
the exact same historical author edition supplies established S4 order, S5 control
bytes and S7 RD links. Never transfer these fields to a different source.
"""
import argparse, contextlib, hashlib, importlib.util, json, os, sqlite3, struct, sys, tempfile, zipfile, zlib, fcntl
from pathlib import Path
from urllib.parse import quote
BASE_GEO='328b7370fed3a72b881ce81b99c2b1d6b0c9c966bd3e91a843f1f404dd80cdb2'
BASE_STRICT='2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f'
CROSS='1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7'
ARCH='a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36'
D='research/omega-native-open-blocker-001'
O27_A='e32ef814537a8c5d438c555861f0d0ef53bf1b2ba37d8ab2b53b88a71102e209'
O27_B='7390cfa665059940c87093efb01c123695ac27719722ebc2024047f34d9f0c67'
LAB='HISTORICAL_AUTHOR_FULL_STRUCTURE_LAB_ONLY'
def need(a,s):
    if not a:raise ValueError(s)
def sha(b):return hashlib.sha256(b).hexdigest()
def fp(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def js(x):return (json.dumps(x,indent=2,sort_keys=True)+'\n').encode()
def ro(p):return 'file:'+quote(str(Path(p).resolve(strict=True)),safe='/')+'?mode=ro&immutable=1'
def original(base):
    folder=Path(base)/D/'map_factory_002'
    path=folder/'H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab'
    need(fp(path)==BASE_STRICT,'wrong structural witness')
    reader=folder/'h26_metric_readback.py'
    need(fp(reader)=='af03b278333fe65f4ec8d5b293e950205f21cbde8036b2dede922ce299d9a80d','wrong independent reader')
    spec=importlib.util.spec_from_file_location('h26_independent_028',reader)
    mod=importlib.util.module_from_spec(spec);sys.modules[spec.name]=mod;spec.loader.exec_module(mod)
    return mod,mod.parse_mp0(path.read_bytes(),2976)
def xy(points,foreign,cap):
    """Ordinary lossless delta-run writer; alternate physical runs need not change topology."""
    out=bytearray();start=0
    while start<len(points):
        x,y=points[start];end=start+1;tail=bytearray()
        while end<len(points) and end-start<cap:
            xx,yy=points[end];dx,dy=xx-x,yy-y
            if not ((-32768<=dx<=32767 if foreign else 0<=dx<=65535) and -32768<=dy<=32767):break
            tail+=struct.pack('<hh' if foreign else '<Hh',dx,dy);x,y=xx,yy;end+=1
        out.extend(struct.pack('<Hii',end-start-1,*points[start]));out.extend(tail);start=end
    return bytes(out)
def bind(archive,geo,owner,hist):
    need(fp(geo)==BASE_GEO,'different historical source generation; no historical control-field transfer')
    need(fp(archive)==ARCH,'wrong archive');owner=Path(owner)
    need(fp(owner/'BUILD.json') in (O27_A,O27_B),'unqualified O27 owner generation')
    m=json.loads((owner/'BUILD.json').read_bytes())
    for name,v in m['artifacts'].items():need(fp(owner/name)==v['sha256'],'altered O27 field '+name)
    with zipfile.ZipFile(archive) as z:raw=z.read('FINAL-CROSSWALK.private.json')
    need(sha(raw)==CROSS,'wrong authored crosswalk')
    rows=json.loads(raw)['records'];del raw
    pts=[{} for _ in hist.parcels];edges=[{} for _ in pts];dups=0;logical=0
    seam=hashlib.sha256();endpoints={}
    with contextlib.closing(sqlite3.connect(ro(geo),uri=True)) as db:
        db.execute('attach database ? as o',(ro(owner/'slots.sqlite'),))
        # Fetch O27 slot bytes exactly once per source occurrence. No lookup by XY.
        source={(w,i):(key,a,b,p,off) for w,i,key,a,b,p,off in db.execute('select g.way_id,g.ordinal,g.key,g.a,g.b,e.panel,p.s5off+e.slot*8 from segments g join o.s5 e on (g.key,g.a,g.b)=(e.key,e.a,e.b) join o.panels p using(panel)')}
        slots={(p,i):(nid,x,y) for p,i,nid,x,y in db.execute('select panel,slot,node,x,y from o.s0')}
    body=(owner/'S5.body').read_bytes()
    for w,i,a,b,forward,hA,hB,placements in rows:
        key,aa,bb,p,off=source[w,i];need((a,b)==(aa,bb) and forward==(a<b),'unoriented historical occurrence')
        j,k,metric=struct.unpack_from('<HHI',body,off);left,right=slots[p,j],slots[p,k]
        need((left[0],right[0])==(a,b),'O27 S5 slots not typed to occurrence')
        ends=(left,right) if forward else (right,left)
        heads=(tuple(hA),tuple(hB))
        for (nid,x,y),head in zip(ends,heads):
            need(endpoints.setdefault(head,(nid,x,y))==(nid,x,y),'primary head identity conflict')
        need(len(placements)==(1 if heads[0][0]==heads[1][0] else 2),'unpaired historical placement')
        localsides=[]
        for pg,slot,*types in placements:
            page=hist.parcels[pg];e=page.edges[slot];ty=tuple(tuple(y) for y in types)
            need(ty==e.ends and metric==e.length,'different historical geometry witness')
            need(slot not in edges[pg],'repeated physical S5')
            for side,((foreign,jj),(nid,x,y),(hpg,hslot)) in enumerate(zip(ty,ends,heads)):
                need(foreign==(pg!=hpg) and (foreign or jj==hslot),'nonreciprocal typed end')
                need((page.foreign if foreign else page.positions)[jj]==(x,y),'foreign historical placement')
                need(pts[pg].setdefault((foreign,jj),(x,y))==(x,y),'ambiguous S0/S2 key')
                if not foreign:localsides.append((side,hpg,hslot))
            edges[pg][slot]=(ty,metric)
        if len(placements)==2:
            need(len(localsides)==2 and {x[0] for x in localsides}=={0,1},'lack of reciprocal primary/foreign ends')
            dups+=1;seam.update(js([key,heads,placements]))
        logical+=1
    return pts,edges,dict(logical=logical,physical=sum(map(len,edges)),reciprocal_historical_pairs=dups,historical_seam_digest=seam.hexdigest(),source_heads=len(endpoints)),m
def page_image(page,pointmap,edges,cap):
    local=[];foreign=[];headbuf=bytearray()
    for j,p in enumerate(page.positions):
        # Augmented S4 heads occupy two coordinate slots; the continuation repeats the preceding head.
        l=pointmap.get((False,j))
        if l is None:
            need(j>0 and len(page.heads.get(j-1,{}))>=5,'unbound primary slot');l=local[j-1]
        need(l==p,'primary slot mismatch');local.append(l)
    for j,p in enumerate(page.foreign):
        l=pointmap[True,j];need(l==p,'foreign S2 mismatch');foreign.append(l)
    edge_bytes=bytearray();incident={j:{} for j in page.heads}
    for idx,e in enumerate(page.edges):
        ends,metric=edges[idx]
        # Same-source opaque controls preserved verbatim; no learned current permission.
        edge_bytes+=struct.pack('<H4sHHI',e.flags,e.detail,ends[0][1],ends[1][1],metric)
        for side,(ext,slot) in enumerate(ends):
            if not ext:incident[slot][idx]=side
    for j,decl in page.heads.items():
        arms=list(decl);degree=len(arms);need(decl==incident[j],'typed incidence differs')
        masks=sum(incident[j][k]<<i for i,k in enumerate(arms))
        w=20 if degree>=5 else 10
        b=(struct.pack('<BBH',degree,masks,0) if w==20 else struct.pack('<BB',degree|(masks<<4),0))
        b+=struct.pack('<'+'H'*degree,*arms);need(len(b)<=w,'oversize S4');headbuf+=b.ljust(w,b'\0')
    s7=b''.join(struct.pack('<HBI',idx,0,rd) for idx,rd in sorted(page.names.items()))
    counts=[len(local),0,len(foreign),0,len(local),len(edges),0,len(page.names),0,0,0]
    sections=[xy(local,False,cap),b'',xy(foreign,True,cap),b'',headbuf,edge_bytes,b'',s7,b'',b'',b'']
    at=46;table=bytearray()
    if at+sum(map(len,sections))>65535:
        need(cap!=65535,'page overflow; no format extension');return page_image(page,pointmap,edges,65535)
    for data,n in zip(sections,counts):table+=struct.pack('<HH',at,n);at+=len(data)
    return bytes(table)+struct.pack('<H',0)+b''.join(sections)
def output(hist,pages,layout):
    """Relocate payloads, not ordinal IDs. Plain B vs compressed A."""
    start=114+28*len(pages);cursor=start;desc=[];streams=[]
    for page,raw in zip(hist.parcels,pages):
        packed=zlib.compress(raw,6) if layout=='A' else raw
        if len(packed)>=len(raw):packed=raw
        desc.append(struct.pack('<4iIHH',*page.bbox,cursor,len(raw),len(packed)))
        cursor+=len(packed);streams.append(packed)
    # Frozen pre-existing NON_DRIVABLE historical header/trailer, not an OEM edition identifier.
    return hist.header+b''.join(desc)+hist.aux+b''.join(streams)
def compare(got,ref):
    need(got.header==ref.header and got.aux==ref.aux and len(got.parcels)==len(ref.parcels),'header')
    for a,b in zip(got.parcels,ref.parcels):
        for k in ('positions','foreign','edges','names','bbox'):need(getattr(a,k)==getattr(b,k),'changed logical field '+k)
        need([(j,list(v.items())) for j,v in a.heads.items()]==[(j,list(v.items())) for j,v in b.heads.items()],'reordered S4 arms')
def build(base,archive,geo,owner,out):
    r,hist=original(base);pts,edges,stats,m=bind(archive,geo,owner,hist)
    root=Path(out);need(not root.exists() and not root.is_symlink(),'fresh destination only')
    info={'schema':'omega028/full-historical-lab/v1','status':LAB,'historical_strict_input':BASE_STRICT,'source_geometry':BASE_GEO,'source_crosswalk':CROSS,'o27_build':fp(Path(owner)/'BUILD.json'),'o27_layout':m['layout'],'counts':stats,'publication':'receipts/code only','native_acceptance':False,'drivable':False,'new_permissions':0,'dated_complete_mp0':False,'outputs':{}}
    with tempfile.TemporaryDirectory(dir=root.parent) as tmp:
        d=Path(tmp)/'complete';d.mkdir();rhs=[]
        for edition,cap in (('A',65535),('B',64)):
            pages=[page_image(page,p,e,cap) for page,p,e in zip(hist.parcels,pts,edges)]
            blob=output(hist,pages,edition);file=edition+'.COMPLETE.NON_DRIVABLE.mp0lab';(d/file).write_bytes(blob)
            got=r.parse_mp0((d/file).read_bytes(),2976);compare(got,hist)
            info['outputs'][edition]={'file':file,'sha256':sha(blob),'bytes':len(blob),'changed_raw_vs_strict':sum(a!=p.raw for a,p in zip(pages,hist.parcels)),'pages':len(pages),'raw_page_digest':sha(b''.join(bytes.fromhex(sha(x)) for x in pages))}
            rhs.append([p.extent for p in got.parcels])
        info['relocated_or_resized_storage_extents']=sum(a!=b for a,b in zip(*rhs))
        info['physical_s7']=sum(len(p.names) for p in hist.parcels);need(stats['physical']==116090 and stats['reciprocal_historical_pairs']==1437,'H26 expected full scope')
        (d/'BUILD-028.json').write_bytes(js(info))
        fd=os.open(root.parent,os.O_DIRECTORY)
        try:fcntl.flock(fd,fcntl.LOCK_EX);need(not root.exists() and not root.is_symlink(),'concurrent target exists');d.rename(root)
        finally:os.close(fd)
    return info
if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('action',choices=['build']);ap.add_argument('base');ap.add_argument('archive');ap.add_argument('geometry');ap.add_argument('qualified_027_owner');ap.add_argument('out');a=ap.parse_args();print(js(build(a.base,a.archive,a.geometry,a.qualified_027_owner,a.out)).decode(),end='')
