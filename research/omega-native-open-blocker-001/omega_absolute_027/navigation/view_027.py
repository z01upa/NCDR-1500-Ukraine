"""Spatial viewport of physical O26 two-point type-20 cells. Sidecar is a LAB index, not an OEM format."""
import argparse, contextlib, hashlib, itertools, json, struct, sys, zlib
from pathlib import Path
HEAD=struct.Struct(">8s32sQIIiiI")
ROW=struct.Struct(">IQIIIiiii32s")
MAGIC=b"V27CELLS"
ENTRY=struct.Struct(">IIH")
def require(v,msg):
    if not v: raise ValueError(msg)
def digest(p):
    with Path(p).open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def overlap(a,b):
    return a[0]<=b[2] and a[2]>=b[0] and a[1]<=b[3] and a[3]>=b[1]
def within(x,y,b):return b[0]<=x<=b[2] and b[1]<=y<=b[3]
def intersects(s,b):
    x,y,u,v=s
    if not overlap((min(x,u),min(y,v),max(x,u),max(y,v)),b):return False
    # With axis projections already overlapping, the only remaining separating axis
    # for segment vs. axis-aligned rectangle is normal to the segment.
    vals=[(u-x)*(j-y)-(v-y)*(i-x) for i in (b[0],b[2]) for j in (b[1],b[3])]
    return min(vals)<=0<=max(vals)
def build(base,cells,out):
    sys.path.insert(0,str(Path(base)/"research/omega-native-open-blocker-001/omega_absolute_026/navigation"))
    from read_strokes import cells as decode
    cells=Path(cells); m=json.loads((cells/'manifest.json').read_bytes());body=cells/'TYPE20.NON_DRIVABLE.labparts'
    pin=digest(body); require(pin==m['files'][body.name],"physical member pin")
    w,h=m['width'],m['height'];ox,oy=m['origin_e5']; size=body.stat().st_size
    rows=[];records=0;cross=0
    with body.open('rb') as f:
        directory=f.read((w*h+1)*10)
        for owner,group in itertools.groupby(decode(body,m),lambda row:row[0]):
            px=[];py=[]
            for _,idx,(x,y,u,v) in group:
                px.extend((x,u));py.extend((y,v));records+=1
                cross+=int((u-ox)//512+w*((v-oy)//512)!=owner)
            off,raw,n=ENTRY.unpack_from(directory,10*owner);end=ENTRY.unpack_from(directory,10*(owner+1))[0]
            require(len(px)==2*n,"cell count");f.seek(off)
            sha=hashlib.sha256(f.read(end-off)).digest()
            rows.append(ROW.pack(owner,off,end-off,raw,n,min(px),min(py),max(px),max(py),sha))
    require(records==m['wire_records'] and len(rows)==m['occupied_cells'],"directory totals")
    out=Path(out)
    with out.open('xb') as f:
        f.write(HEAD.pack(MAGIC,bytes.fromhex(pin),size,w,h,ox,oy,len(rows)))
        f.writelines(rows)
    def info(p):return dict(bytes=p.stat().st_size,sha256=digest(p))
    return dict(schema='o27/viewport-receipt/v1',geometry_sha256=m['geometry_sha256'],profile=m['profile'],
                members={'FEA.VIEW':info(out),'FEA.CELLS':info(body)},records=records,cross_cell_strokes=cross,
                cells=len(rows),source_holds=m['holds'],native_atlas=False,road_permissions=0)
def unpack(raw):
    if raw[0:8]!=b'\x14\0\0\0\0\0\0\x02' or raw[16:18]!=b'\1\0' or raw[8:16]!=raw[18:26]:raise ValueError('not the supported stroke')
    x,y=struct.unpack_from('>ii',raw,8);a,b=struct.unpack_from('>hh',raw,26)
    require((a,b)!=(0,0),'zero physical stroke')
    return x,y,x+a,y+b
class View:
    """Call with separately pinned, independently opened streams (e.g. EditionSession)."""
    def __init__(self,idx,body):
        head=idx.read(HEAD.size);require(len(head)==HEAD.size,"truncated head")
        magic,pin,size,w,h,ox,oy,n=HEAD.unpack(head)
        require(magic==MAGIC and 0<n<=w*h<=500000 and not (ox%512 or oy%512),"viewport head")
        self.pin=pin.hex();self.w=w;self.h=h;self.ox=ox;self.oy=oy;self.body=body
        body.seek(0,2);require(body.tell()==size,'mixed member size');self.rows=[]
        prev=-1;end=10*(w*h+1); require(end<=size,"directory outside member")
        for i in range(n):
            data=idx.read(ROW.size);require(len(data)==ROW.size,"truncated index")
            owner,off,sz,raw,count,*tail=ROW.unpack(data);box=tuple(tail[:4]);sha=tail[4]
            require(prev<owner<w*h and off==end and 0<sz<=raw==30*count<=1_000_000 and off+sz<=size
                    and ox<=box[0]<=box[2]<ox+512*w and oy<=box[1]<=box[3]<oy+512*h,'bad row')
            self.rows.append((owner,off,sz,raw,count,box,sha));prev=owner;end=off+sz
        require(end==size and idx.read(1)==b'','directory coverage')
    def query(self,box):
        require(len(box)==4 and all(type(i) is int for i in box) and box[0]<=box[2] and box[1]<=box[3],'invalid box')
        hits=[];visited=inflated=bytes_read=foreign=through=0
        for owner,off,sz,raw,n,bounds,sha in self.rows:
            if not overlap(bounds,box):continue
            visited+=1; self.body.seek(off);b=self.body.read(sz);bytes_read+=len(b)
            require(len(b)==sz and hashlib.sha256(b).digest()==sha,"physical cell bytes disagree with index")
            if sz!=raw:
                z=zlib.decompressobj();b=z.decompress(b,raw+1)
                require(z.eof and not z.unconsumed_tail and not z.unused_data,'invalid compressed cell')
            require(len(b)==raw,"bad cell expansion");inflated+=n
            for i in range(n):
                s=unpack(b[30*i:30*i+30]);x,y,u,v=s
                require((x-self.ox)//512+self.w*((y-self.oy)//512)==owner,"wrong physical owner")
                if intersects(s,box):
                    hits.append((owner,i,s))
                    foreign+=not within(x,y,box);through+=not within(x,y,box) and not within(u,v,box)
        return hits,dict(total_cells=len(self.rows),cells_read=visited,stored_bytes_read=bytes_read,decoded=inflated,hits=len(hits),start_outside=foreign,both_ends_outside=through)
def render(hits,box,out):
    from PIL import Image,ImageDraw
    im=Image.new('RGB',(920,640),'#0f2230');d=ImageDraw.Draw(im)
    scale=min(875/max(1,box[2]-box[0]),560/max(1,box[3]-box[1]))
    mx,my=(box[0]+box[2])/2,(box[1]+box[3])/2
    def point(x,y):return 460+(x-mx)*scale,325-(y-my)*scale
    for _,__,(x,y,u,v) in hits:d.line((point(x,y),point(u,v)), fill='#65dcdb',width=2)
    d.rectangle((0,0,920,35),fill='#091620');d.text((12,11),f'PHYSICAL TYPE-20   |   {len(hits)} selected strokes   |   LAB / NON_DRIVABLE',fill='white')
    d.rectangle((0,609,920,640),fill='#091620');d.text((12,619),'(c) OpenStreetMap contributors | ODbL 1.0       Independent diagnostic; not Siemens Atlas',fill='white')
    with Path(out).open('xb') as f:im.save(f,'PNG')
def main():
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest='op',required=True)
    q=s.add_parser('index');q.add_argument('base');q.add_argument('cells_dir');q.add_argument('output')
    q=s.add_parser('query');q.add_argument('view');q.add_argument('wire');q.add_argument('bbox',nargs=4,type=int);q.add_argument('--png');q.add_argument('--view-pin',required=True)
    a=p.parse_args()
    if a.op=='index': print(json.dumps(build(a.base,a.cells_dir,a.output),sort_keys=True));return
    require(digest(a.view)==a.view_pin,'wrong viewport generation')
    with open(a.view,'rb') as i,open(a.wire,'rb') as b:
        v=View(i,b);require(digest(a.wire)==v.pin,'wrong FEA generation');hits,m=v.query(tuple(a.bbox))
        if a.png:render(hits,a.bbox,a.png)
        print(json.dumps(m,sort_keys=True))
if __name__=='__main__':main()
