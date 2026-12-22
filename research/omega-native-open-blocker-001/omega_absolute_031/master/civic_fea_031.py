"""Read physical search-to-geometry and candidate fine graphics without asserting identity from XY alone."""
import collections,contextlib,hashlib,json,sqlite3,struct,zlib
from pathlib import Path
def req(cond,msg):
    if not cond:raise ValueError(msg)
def sha(p):
    with open(p,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def ro(p):return sqlite3.connect(Path(p).resolve(strict=True).as_uri()+'?mode=ro&immutable=1',uri=True)
def fine(path,needed):
    draw=collections.Counter()
    with open(path,'rb') as f:
        f.seek(100); grid=struct.unpack('>19i',f.read(76));n=grid[6]*grid[7];f.seek(grid[-1]);table=f.read((n+1)*10)
        for i in range(n):
            off,size,num=struct.unpack_from('>IIH',table,10*i);end,=struct.unpack_from('>I',table,10*(i+1));req(0<=end-off<=size==30*num,'cell span')
            if not size:continue
            f.seek(off);b=f.read(end-off);b=zlib.decompress(b) if len(b)<size else b;req(len(b)==size,'decoded FEA size')
            for typ,flags,sub,nverts,x,y,mask,z,u,v,dx,dy in struct.iter_unpack('>BBHiiiBBiihh',b):
                req((typ,flags,sub,nverts,x,y,mask,z)==(20,0,0,2,u,v,1,0),'not a qualified fine vector')
                shape=(u,v,u+dx,v+dy)
                if shape in needed:draw[shape]+=1
    return draw
def audit(geo,typed,search,relocated,frame):
    search=Path(search);relocated=Path(relocated);r=json.loads((relocated/'READBACK.json').read_bytes())
    req((r['geometry'],r['fields029'],r['search_manifest'])==tuple(map(sha,(geo,typed,search/'EDITION.json'))),'foreign input edition')
    req((r['directory_sha256'],r['wire_sha256'])==tuple(map(sha,(relocated/'DIRECTORY.json',relocated/'S7.spans'))),'relocation extent')
    led=json.loads((search/'unicode-source.private.json').read_bytes());ords={}
    for i,row in enumerate(led):
        req(row['author_rd']==i and bool(row['ways']),'invalid or repeated RD owner')
        for w,_ in row['ways']:
            req(w not in ords,'way has more than one administrative street owner');ords[w]=i
    logical={};count=collections.Counter();physicals=0
    with contextlib.closing(ro(geo)) as g,contextlib.closing(ro(typed)) as db,(relocated/'S7.spans').open('rb') as wire:
        for panel,off,n in json.loads((relocated/'DIRECTORY.json').read_bytes()):
            req(wire.tell()==off,'directory boundary')
            for slot,attribute,rd in struct.iter_unpack('<HBI',wire.read(n*7)):
                req(attribute==0,'unknown S7 tag');k,=db.execute('select key from slots where parcel=? and slot=?',(panel,slot)).fetchone()
                way,a,b,x,y,u,v=g.execute('select way_id,a,b,ax,ay,bx,by from segments where key=?',(k,)).fetchone()
                req(ords.get(way)==rd,'slot points to different source owner')
                # Exact half-to-even integer projection; no float rounding or invented offset.
                def p(t):
                    q,r=divmod(t,100)
                    return q+int(r>50 or r==50 and q%2)
                shape=(p(x),p(y),p(u),p(v))
                req(tuple(shape[:2])!=tuple(shape[2:]),'held punctal geometry leaked'); value=(a,b,way,rd,*shape)
                if k in logical:req(logical[k]==value,'copy differs from logical source')
                else:logical[k]=value;count[shape]+=1
                physicals+=1
        req(not wire.read(1),'unowned S7 tail')
    wanted=set(count);draw=fine(frame,wanted);req(set(draw)==wanted and all(draw[k]>=count[k] for k in count),'a named source geometry is absent from actual FEA')
    digest=hashlib.sha256()
    for k,val in sorted(logical.items()):digest.update(json.dumps([k,*val],separators=(',',':')).encode()+b'\n')
    # A real semantic negative: same accepted owner table and same coordinate extents do not suffice if mapped to a different RD.
    neg=False
    for val in logical.values():
        _,_,way,rd,*_=val
        wrong=next((row['author_rd'] for row in led if row['author_rd']!=rd),None)
        if wrong is not None:
            try:req(ords.get(way)==wrong,'slot points to different source owner')
            except ValueError:neg=True
            break
    return {'physical_named_rows':physicals,'distinct_logical_named_rows':len(logical),'distinct_FEA_shapes':len(count),'named_rows_with_exactly_one_source_named_edge_and_one_graphic_record':sum(count[k] for k in count if count[k]==draw[k]==1),'named_rows_without_unique_graphic_record':sum(count[k] for k in count if not count[k]==draw[k]==1),'logical_sha256':digest.hexdigest(),'incorrect_RD_owner_refused':neg,'qualification':'source way and typed occurrence identity + equal ordered wire geometry; identical FEA strokes carry no independent way identity; not label acceptance','native':False,'route_permissions':0}
