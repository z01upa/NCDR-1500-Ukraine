"""Build author-only FEA level frames from actual complete LAB MP0 or O26 type20 cells.
Never a device file. Bytes 0..87 are the historic inert, all-zero LAB prefix.
"""
import argparse, collections, hashlib, importlib.util, json, math, os, sqlite3, struct, sys, tempfile, zlib
from pathlib import Path
STAGES='research/omega-native-open-blocker-001'
SCALES=[[50,100,200,500],[1000,2000,5000],[10000,20000],[50000,100000,200000,500000]]
BASE_RD='21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108'
ROW=struct.Struct('>IIH')
def need(ok,msg):
    if not ok: raise ValueError(msg)
def pin(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def sealed(path,expected):
    need(len(expected)==64 and pin(path)==expected,'unqualified source or mixed edition: '+Path(path).name)
def frame(cells,nx,ny,origin,pitch,scales,layout):
    """Emit historical inner structure with absolute offsets. Class selectors and masks are LAB policies."""
    h=bytearray(404);out=bytearray();maxraw=maxstored=0;counts=[];carry=[0]*4
    for level,keys in enumerate(scales):
        ox,oy=origin[level];dx,dy=pitch[level];w,hg=nx[level],ny[level]
        need(0<w*hg<=500000 and dx>1 and dy>1,'grid extent')
        start=len(h)+len(out);carry[:len(keys)]=keys
        struct.pack_into('>19i',h,100+76*level,ox,oy,ox+dx*w-1,oy+dy*hg-1,dx,dy,w,hg,0,len(keys),*carry,0,0,0,0,start)
        table=bytearray(10*(w*hg+1));payload=bytearray();base=start+len(table);occ=total=0
        for ix in range(w*hg):
            rows,n=cells(level,ix)
            need(isinstance(rows,bytes) and 0<=n<=65535 and len(rows)<=4_000_000 and bool(rows)==bool(n),'cell extent')
            if n:
                occ+=1;total+=n;b=zlib.compress(rows,9);b=b if len(b)<len(rows) else rows
            else:b=b''
            ROW.pack_into(table,10*ix,base+len(payload),len(rows),n);payload+=b;maxraw=max(maxraw,len(rows));maxstored=max(maxstored,len(b))
        ROW.pack_into(table,10*w*hg,base+len(payload),0,0);out+=table+payload
        counts.append(dict(level=level,records=total,cells=w*hg,occupied=occ))
    struct.pack_into('>III',h,88,4,maxraw,maxstored)
    return bytes(h+out),counts
def decode_mp0(repo,path,expected,rd_path,search_manifest_pin=None):
    sealed(path,expected)
    city_names=None
    if search_manifest_pin is None:sealed(rd_path,BASE_RD)
    else:
        sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'resources'));import search028 as civic
        root=Path(rd_path).parent;mf=root/'SEARCH.json';sealed(mf,search_manifest_pin);m=json.loads(mf.read_bytes())
        need(m['mp0_sha256']==expected and m['schema']=='omega028/physical-search-v1' and not m['native'] and not m['route_target'] and m['real_s8']==0,'wrong search/MP0 edition')
        need(Path(rd_path).name==civic.name('RD'),'not the registered RD')
        cty=root/civic.name('CTY')
        for f in (Path(rd_path),cty):sealed(f,m['files'][f.name]['sha256'])
        _,reader,_=civic.modules(repo);head=civic.fence(expected,m['layout'])
        n,raw=reader.envelope(reader.unpack_physical(cty.read_bytes())[0],'CTY',head);nr,rd=reader.envelope(Path(rd_path).read_bytes(),'RD',head)
        need(len(raw)==178*n and len(rd)==60*nr and nr==2976,'civic bounds')
        city_names={}
        for owner,pad,t,tail in struct.iter_unpack('<I30s76s68s',raw):
            name,_,stuff=t.partition(bytes(1));need(owner==len(city_names) and name and not any(pad+tail+stuff),'bad CTY owner or label')
            city_names[owner]=name.decode('ascii')
    sys.path.insert(0,str(Path(repo)/STAGES/'map_factory_002'));from h26_metric_readback import parse_mp0
    b=Path(rd_path).read_bytes();need(len(b)==94+60*2976,'RD extent')
    image=parse_mp0(Path(path).read_bytes(),2976)
    edges=[];anchors={};holds=collections.Counter();s7=0
    for p in image.parcels:
        for n,e in enumerate(p.edges):
            a,bp=((p.foreign if ext else p.positions)[idx] for ext,idx in e.ends)
            x,y=a;u,v=bp;dx=u-x;dy=v-y
            need(a!=bp and -32768<=dx<32768 and -32768<=dy<32768,'straight record not representable: no silent drops')
            edges.append((x,y,u,v))
            if n in p.names:
                s7+=1;rd=p.names[n];raw=b[94+60*rd:154+60*rd];owner=struct.unpack_from('<I',raw)[0]
                raw_name=raw[24:60].split(b'\0',1)[0]
                if not 0<len(raw_name)<=34 or any(not 32<=c<=126 for c in raw_name):
                    holds['unrepresentable_S7_name_occurrences']+=1;continue
                old=anchors.get(rd)
                val=(x,y,u,v,owner,raw_name)
                if old is None or val[:4]<old[:4]:anchors[rd]=val
    return edges,anchors,dict(holds),s7,city_names
def emit(repo,mp0,expect,rd,out,atlas,search_manifest_pin=None):
    edges,anchors,holds,s7,city_names=decode_mp0(repo,mp0,expect,rd,search_manifest_pin);pitch=512
    xx=[q[j] for q in edges for j in (0,2)]; yy=[q[j] for q in edges for j in (1,3)]
    ox=min(xx)//pitch*pitch;oy=min(yy)//pitch*pitch;nx=(max(xx)-ox)//pitch+1;ny=(max(yy)-oy)//pitch+1;del xx,yy
    def owner(x,y):return (y-oy)//pitch*nx+(x-ox)//pitch
    defs=[collections.defaultdict(list),collections.defaultdict(list)];search=[]
    for x,y,u,v in sorted(edges):
        defs[0][owner(x,y)].append(struct.pack('>BBHiiiBBiihh',20,0,0,2,x,y,1,0,x,y,u-x,v-y))
    for idx,(x,y,u,v,city,name) in sorted(anchors.items(),key=lambda x:(x[1],x[0])):
        c=owner(x,y);n=len(defs[1][c]);defs[1][c].append(struct.pack('>BBHiiiB',195,7,0,2,x,y,1)+name+b'\0'+struct.pack('>iiii',x,y,x,y))
        search.append(dict(rd=idx,cty=city,cell=c,ordinal=n,anchor=[x,y],name=name.decode('ascii')))
    def rows(level,i):
        items=defs[level].get(i,()) if level<2 else ();return b''.join(items),len(items)
    # Coarse slots have no supported mapped road styles: represent an EMPTY level, not imputed road classes.
    raw,levels=frame(rows,[nx,nx,1,1],[ny,ny,1,1],[(ox,oy)]*4,[(pitch,pitch)]*2+[(nx*pitch,ny*pitch)]*2,SCALES,None)
    write_new(out,raw)
    result=dict(schema='o28/held-fea-from-physical-mp0/1',mp0_sha256=expect,rd_sha256=pin(rd),search_manifest_sha256=search_manifest_pin,city_names=city_names,fea_sha256=hashlib.sha256(raw).hexdigest(),levels=levels,
        label_mode='one existing endpoint per RD, chosen lexicographically over actual oriented named S5; exact ASCII RD spelling, not inferred OEM label position',
        physical_s5_occurrences=len(edges),physical_s7_occurrences=s7,labels=len(search),holds=holds,native_atlas=False,oem_accepted=False,
        dispositions=['PHYSICAL_TYPE20_LAB','PHYSICAL_TYPE195_LAB','NO_COARSE_STYLES','NO_COARSE_STYLES'],real_s8=0,permissions_added=0,search=sorted(search,key=lambda r:r['rd']))
    write_new(atlas,(json.dumps(result,sort_keys=True,separators=(',',':'))+'\n').encode());result.pop('search');return result
def write_new(path,data):
    p=Path(path);fd,t=tempfile.mkstemp(prefix='.fea-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:f.write(data)
        os.link(t,p)
    finally:os.unlink(t)
if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__)
    for k in ('repo','mp0','expect_sha','rd','output','index'):a.add_argument(k)
    a.add_argument('--search-manifest-pin');q=a.parse_args();print(json.dumps(emit(q.repo,q.mp0,q.expect_sha,q.rd,q.output,q.index,q.search_manifest_pin),sort_keys=True))
