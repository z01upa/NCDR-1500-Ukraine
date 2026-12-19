"""Exact DDI clipping, line selection, and RGB565 pixel writes on a lab surface.

Only numeric/path arguments and an explicitly offscreen RAM descriptor are
provided. No GPESurf/GWES/MMIO handles, callbacks or live return values are
made up. Native substeps are linked by checked ABI packets.
"""
from __future__ import annotations
import argparse
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import struct
import sys

BASE="bb77e78e59eed93179345b1d4cd2a11f5c69a387"
TREE="research/omega-native-open-blocker-001"
SEGM=(0x96c7c8,0x96cb02)
CLIPS=(0x96c614,0x96c6f2)
PICK=(0x9665a8,0x9665f2)
PIXEL=(0x9667d8,0x9669b0)
BUF,DEST,PARAM,RCL=(0x15140000+0x10000*i for i in range(4))
MATH=((0x969bec,0x969c02),(0x969c4c,0x969c62),(0x1fbf638,0x1fbf796),(0x1fc3b60,0x1fc3c40))
W,H,PITCH=128,96,264
INK,BACK=0xe9c2,0x0821
GUARD=b'\x71\x9e'*8
PIN08="8e8209885d241049ccf85a07d3a1158eebb817406a756f0407c762b9df505837"

def need(ok,why):
    if not ok: raise ValueError(why)

def hx(raw):return sha256(raw).hexdigest()

def raster08(repo):
    f=repo/TREE/'omega_absolute_008/atlas/stock_polygon_mf8.py'
    need(hx(f.read_bytes())==PIN08,"wrong Atlas 008 raster source")
    spec=importlib.util.spec_from_file_location('stock_polygon_mf8',f)
    m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m;spec.loader.exec_module(m)
    return m

def background(ink=BACK):
    return struct.pack('<H',ink)*(PITCH*H//2)

def rectangle_ok(rect):
    a,b,c,d=rect
    return 0<=a<c<=W and 0<=b<d<=H

def acceptable_pixel(a,b,p,slack=1):
    """Independent rational segment test, allowing implemented tie choices."""
    x,y=a; X,Y=b; M=max(abs(X-x),abs(Y-y))
    if not M:return False
    if abs(X-x)>=abs(Y-y):
        sign=1 if X>x else -1
        t=(p[0]-x)*sign
        return 0<=t<M and abs((p[1]-y)*M-(Y-y)*t)*2<=slack*M
    sign=1 if Y>y else -1
    t=(p[1]-y)*sign
    return 0<=t<M and abs((p[0]-x)*M-(X-x)*t)*2<=slack*M

# Octant table observed from the genuine writer 0x966838. Major and
# minor coordinate pairs are independently reconstructed from the ABI.
OCTANTS=(((1,0),(0,1)),((0,1),(1,0)),((0,1),(-1,0)),((-1,0),(0,1)),
         ((-1,0),(0,-1)),((0,-1),(-1,0)),((0,-1),(1,0)),((1,0),(0,-1)))

def params_pixels(words):
    x,y,count,dm,dn,gamma,direction=words[1:8]
    (dx,dy),(du,dv)=OCTANTS[direction]
    phase=gamma+dn
    for _ in range(count):
        yield (x,y)
        x+=dx; y+=dy
        if dn:
            if phase>=0:
                x+=du;y+=dv
                phase-=dm
            phase+=dn

class Lines:
    def __init__(self,repo,decoded,modules):
        self.g=raster08(repo)
        self.r=self.g.Raster(repo,decoded,modules)
    def bounded(self,entry,segment,setup,args,writes,stop=None,extra=(),watch=()):
        v=self.r.vm
        v.allowed_writes=None
        def stage(q):
            setup(q)
            q.allowed_writes=((self.r.stack-0x100,self.r.stack+0x240),*writes)
        rows=[]
        kwargs={} if stop is None else {'stop_at':stop}
        v.run(b'',entry=entry,allowed=segment,allowed_extra=extra,setup=stage,abi=args,
              budget=90000,output_size=0,watch=watch,observer=rows.append,**kwargs)
        return [x for x in rows if x['kind']=='WRITE']
    def line(self,a,b,rect,initial,ink=INK):
        need(rectangle_ok(rect) and len(initial)==PITCH*H and 0<=ink<=0xffff,
             'bad explicit numerical framebuffer')
        need(all(-400<=k<=400 for p in (a,b) for k in p),'outside bounded pixel profile')
        r=self.r;st=r.stack; frame=st+0xa0;shape=struct.pack('<4i',*rect)
        v=r.vm
        def first(q):
            q.put(st,bytes(0x210));q.put(RCL,shape)
        self.bounded(CLIPS[0],CLIPS,first,dict(r14=frame,r8=RCL),(),stop=0x96c6f4)
        clips=v.read(frame+0x34,128)
        need(clips[:16]==shape,"stock scale/orientation clip did not keep caller clip")
        cs=v.steps
        # Frame content stores only numeric clipping terms and explicit colour
        # and destination descriptor. The dormant caller pLine stays zero.
        def prep_segment(q):
            q.put(st,bytes(0x210));q.put(frame+0x34,clips)
            q.put(frame+0x24,struct.pack('<3I',DEST,ink,0))
            q.put(frame+0x30,struct.pack('<H',0x0d0d))
        try:
            self.bounded(SEGM[0],SEGM,prep_segment,
                    dict(r14=frame,r8=0,r4=16*a[0],r5=16*a[1],r6=16*b[0],r7=16*b[1]),(),
                    stop=0x96cb04,extra=MATH)
        except ValueError as err:
            if str(err)!="external control transfer 0096cb30":raise
            return initial,dict(rejected_at_native_clip=True,clip_steps=cs,numeric_steps=v.steps,pixel_stores=0)
        raw=v.read(frame-4,56)
        p=unpack_params(raw)
        need(p[3]>0 and p[3]<=max(W,H) and p[4]>=p[5]>=0 and p[7]<8 and p[10]==DEST and p[11]==ink,
             "native fields do not describe a bounded line")
        sg=v.steps
        # This is the stock offscreen numerical descriptor used by the leaf:
        # pBits, stride, bpp index, hardware flag false. It has no vtable,
        # cannot be passed back to Atlas, and is not a CE surface.
        desc=struct.pack('<5I',0,BUF,PITCH,4,0)
        def params(q):
            q.put(PARAM,raw);q.put(DEST,desc)
        self.bounded(PICK[0],PICK,params,dict(r4=0,r5=PARAM,r6=1),((PARAM,PARAM+4),))
        chosen=v.read(PARAM,56)
        ss=v.steps
        need(struct.unpack_from('<I',chosen)[0]==PIXEL[0] and chosen[4:]==raw[4:],
             "stock selector did not choose exact software RGB565 writer")
        def paint(q):
            q.put(PARAM,chosen);q.put(DEST,desc);q.put(BUF-len(GUARD),GUARD+initial+GUARD)
        writes=self.bounded(PIXEL[0],PIXEL,paint,dict(r4=0,r5=PARAM),((BUF,BUF+len(initial)),),
                         watch=((BUF,BUF+len(initial),'native software RGB565 line'),))
        coords=[]
        final=bytearray(initial)
        for row in writes:
            off=row['addr']-BUF
            y,xx=divmod(off,PITCH);x=xx//2
            need(xx%2==0 and row['size']==2 and row['value']==ink and
                 row['before']==int.from_bytes(final[off:off+2],'little') and
                 rect[0]<=x<rect[2] and rect[1]<=y<rect[3] and acceptable_pixel(a,b,(x,y),slack=2),
                 f"unmatched stock line store {a}→{b} at {(x,y)}; native input {p[1:8]}")
            final[off:off+2]=struct.pack('<H',ink);coords.append((x,y))
        need(coords==list(params_pixels(p)) and len(coords)==p[3] and len(set(coords))==p[3] and
             all(max(abs(x-X),abs(y-Y))==1 for (x,y),(X,Y) in zip(coords,coords[1:])),
             "line count/noncontiguous raster")
        got=v.read(BUF,len(initial))
        need(got==bytes(final) and v.read(BUF-len(GUARD),len(GUARD))==v.read(BUF+len(initial),len(GUARD))==GUARD
             and v.regs()['r0']==0,"line bytes/guards")
        res=dict(rejected_at_native_clip=False,clip_steps=cs,numeric_steps=sg,selector_steps=ss,
                 render_steps=v.steps,pixel_stores=len(writes),native_selected_raster=hex(PIXEL[0]),
                 output_sha256=hx(got),exact_abi_recurrence_verified=True,geometric_half_pixel_disagreements=sum(not acceptable_pixel(a,b,c) for c in coords),coords_sha256=hx(b''.join(struct.pack('<HH',*p) for p in coords)))
        return got,res

def unpack_params(raw):
    return struct.unpack('<I6i5I2I',raw)

def run(repo,decoded,modules):
    d=Lines(repo,decoded,modules)
    pairs=(((20,20),(42,20)),((42,20),(20,20)),((20,20),(20,42)),((20,42),(20,20)),
      ((20,20),(42,42)),((20,20),(42,36)),((20,20),(28,2)),((20,20),(3,10)),
      ((-3,14),(16,14)),((50,31),(180,31)),((-4,5),(-2,10)),((20,20),(20,20)))
    pos=[]
    for i,(a,b) in enumerate(pairs):
        init=background()
        plane,s=d.line(a,b,(0,0,W,H),init)
        if i<10:
            need(s['pixel_stores']>0,'expected exact synthetic positive')
            if a[0]==b[0] or a[1]==b[1]:
                dx,dy=b[0]-a[0],b[1]-a[1]
                n=max(abs(dx),abs(dy))
                pts=[(a[0]+dx*j//n,a[1]+dy*j//n) for j in range(n)]
                pts=[(x,y) for x,y in pts if 0<=x<W and 0<=y<H]
                oracle=bytearray(init)
                for x,y in pts: struct.pack_into('<H',oracle,y*PITCH+2*x,INK)
                need(plane==bytes(oracle),"axis raster bytes differ from independent mask")
        else:need(plane==init and s['pixel_stores']==0,"no-pixel control changed plane")
        pos.append(dict(a=a,b=b,**s))
    return dict(schema="mf9-stock-software-line-component-v1",base=BASE,format="RGB565",dimensions=[W,H],
                scope="stock numeric line clipping + offscreen DDI software writer; not Atlas or Q2",
                cases=pos,pixel_stores=sum(r['pixel_stores'] for r in pos),live_frame=False,status="BLOCKER 001 / NO_GO")

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('repo','decoded','modules'):p.add_argument(n,type=Path)
    print(json.dumps(run(**vars(p.parse_args())),sort_keys=True,indent=2))
