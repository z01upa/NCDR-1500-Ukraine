"""Original DDI edge assembly + scan conversion + RGB565 stores, not an Atlas frame."""
from __future__ import annotations

import argparse
from fractions import Fraction
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
from struct import iter_unpack, pack, unpack_from
import sys

BASE = "547ae45cc486e1aa4175e2dacd371287b5d22064"
TREE = "research/omega-native-open-blocker-001"
PINS = {
    "one_road/s4_field_291.py": "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8",
    "omega_absolute_005/rom_dependency_inventory.py": "f5c767c6535fe25d06a06ef657e2bdc1a4b77c848e665514f1a81eac04d95120",
}
CTX, EDGES, PARMS, DST, CLIP, PIX = (0x15000000+i*0x10000 for i in range(6))
EDGE = (0x96da24, 0x96dbc6)
SCAN = (0x96dbd8, 0x96de86)
PICK = (0x96e00c, 0x96e114)
FILL = (0x96ed0c, 0x96ed6e)
MATH = (0x969bec, 0x969c02)
WIDTH, HEIGHT, PITCH = 64, 48, 136
INK, BACK = 0xe9c2, 0x0821
GUARD = b'\x9e\x71'*4

def need(ok, reason):
    if not ok:
        raise ValueError(reason)

def hx(raw):
    return sha256(raw).hexdigest()

def digest(pts):
    return hx(b''.join(pack('<2i',*p) for p in pts))

def load_module(root, path):
    f=root/TREE/path
    need(hx(f.read_bytes())==PINS[path], 'unexpected replay helper')
    spec=spec_from_file_location(path.rsplit('/',1)[-1][:-3],f)
    m=module_from_spec(spec)
    sys.modules[spec.name]=m
    spec.loader.exec_module(m)
    return m

class Raster:
    def __init__(self, root, decoded, modules):
        import pypcode
        need(pypcode.__version__=="3.3.3","incorrect interpreter dependency")
        self.m=load_module(root,'one_road/s4_field_291.py')
        inv=load_module(root,'omega_absolute_005/rom_dependency_inventory.py')
        mods,self.original_rom=inv.modules_for(decoded,modules)
        ddi,core=(mods[name] for name in ('ddi.dll','coredll.dll'))
        self.bindings={}
        self.pins={d.name: hx(d.sections[0].data) for d in (ddi,core)}
        regions=[(d.linkbase+s.rva,d,s) for d in (ddi,core) for s in d.sections if s.size]
        for slot,symbol,tid in ((0x971050,'_divls',2001),(0x971054,'_modls',2005)):
            target=ddi.uint(slot-ddi.linkbase)
            real=core.symbols[symbol]
            need(real==tid and ('coredll.dll',None,real,target) in ddi.imports and core.exports[real]['link_va']==target,
                 "DDI arithmetic import does not resolve")
            self.bindings[symbol] = {'iat':hex(slot),'ordinal':real,'target':hex(target)}
        owner=self
        class Protected(self.m.VM):
            allowed_writes=None
            def put(q,a,data):
                if data and q.allowed_writes is not None:
                    need(any(lo<=a and a+len(data)<=hi for lo,hi in q.allowed_writes),
                         f'unexpected stock write at {a:#x}')
                need(not any(a<base+sec.size and base<a+len(data) for base,mod,sec in regions),
                     "stock modules are immutable")
                return super().put(a,data)
            def read(q,a,n):
                for base,mod,sec in regions:
                    if base<=a<=base+sec.size-n:
                        if q.pc==a and n==2:
                            owner.execs.add(a)
                        return mod.read(a-mod.linkbase,n)
                return super().read(a,n)
        self.vm=Protected(b'')
        self.execs=set()

    @property
    def stack(self):
        return self.m.STACK

    def call(self, args, entry, allowed, setup, writes, budget=80000, extra=(), watches=()):
        v=self.vm
        v.allowed_writes=None
        def stage(q):
            setup(q)
            q.allowed_writes=(*writes,(self.stack-0x100,self.stack+0x40))
        rows=[]
        v.run(b"", entry=entry, abi=args, setup=stage, allowed=allowed,
              allowed_extra=extra, budget=budget, output_size=0, watch=watches, observer=rows.append)
        return [row for row in rows if row["kind"]=="WRITE"]

    def render(self, contours, clip):
        need(1<=len(contours)<=4 and all(3<=len(c)<=32 for c in contours),
             "outside reviewed contour bounds")
        need(all(-128<=q<=2000 for c in contours for v in c for q in v),
             "outside reviewed fixed-point bounds")
        l,t,r,b=clip
        need(0<=l<=r<=WIDTH and 0<=t<=b<=HEIGHT,"clip must protect surface extent")
        self.execs=set()
        segs=tuple((a,b) for c in contours for a,b in zip(c,c[1:]+c[:1]))
        ctx=pack('<8I',EDGES,0,0,0,len(segs)+1,0,0,0)
        area=b'\xb6'*(52*(len(segs)+1))
        asteps=0
        for (x,y),(X,Y) in segs:
            def put(v):
                v.put(CTX,ctx)
                v.put(EDGES,area)
                v.put(self.stack+16,pack('<i',Y))
            self.call(dict(r4=CTX,r5=x,r6=y,r7=X),EDGE[0],EDGE,put,
                      ((CTX,CTX+len(ctx)),(EDGES,EDGES+len(area))),
                      extra=(MATH,(0x1fbf638,0x1fbf6ec),(0x1fc3b60,0x1fc3c40)))
            ctx=self.vm.read(CTX,len(ctx))
            area=self.vm.read(EDGES,len(area))
            asteps+=self.vm.steps
        count=unpack_from('<I',ctx,20)[0]
        need(count==sum((min(y,Y)+15)//16 < (max(y,Y)+15)//16 for (x,y),(X,Y) in segs),
             'expected native active edge count')
        initial=pack('<H',BACK)*(PITCH*HEIGHT//2)
        args=bytearray(72)
        for offset,value in ((4,DST),(32,INK),(40,0xf0f0)):
            args[offset:offset+4]=pack('<I',value)
        def style(v):
            v.put(DST,pack('<4I',0,PIX,PITCH,4))
            v.put(PARMS,args)
        self.call(dict(r4=PARMS),PICK[0],PICK,style,((PARMS,PARMS+4),),budget=1500)
        chosen,=unpack_from('<I',self.vm.read(PARMS,4))
        need(chosen==FILL[0],"expected genuine RGB565 solid DDI selector")
        ssteps=self.vm.steps
        args[:4]=pack('<I',chosen)
        def setup(v):
            style(v)
            v.put(CTX,ctx)
            v.put(EDGES,area)
            v.put(CLIP,pack('<4i',*clip))
            v.put(PIX-len(GUARD),GUARD+initial+GUARD)
        pixels=self.call(dict(r4=CTX,r5=PARMS,r6=CLIP,r7=0),SCAN[0],SCAN,setup,
                         ((CTX,CTX+len(ctx)),(EDGES,EDGES+len(area)),(PARMS+20,PARMS+24),
                          (PIX,PIX+len(initial))),
                         extra=(FILL,),watches=((PIX,PIX+len(initial),"RGB565"),))
        pos=[divmod(e['addr']-PIX,PITCH) for e in pixels]
        expected=oracle(contours,clip)
        need(all(e['size']==2 and e['before']==BACK and e['value']==INK for e in pixels),
             "unexpected stock pixel size/color/overdraw")
        need(pos==sorted((y,x*2) for x,y in expected), "independent winding oracle disagrees")
        data=self.vm.read(PIX,len(initial))
        guess=bytearray(initial)
        for x,y in expected: guess[y*PITCH+x*2:y*PITCH+x*2+2]=pack('<H',INK)
        need(data==bytes(guess) and self.vm.read(PIX-len(GUARD),len(GUARD))==GUARD
             and self.vm.read(PIX+len(initial),len(GUARD))==GUARD,"guard/padding or final mismatch")
        self.last_plane=data
        return dict(contour_sizes=list(map(len,contours)), shape_sha256=hx(b''.join(
                    bytes.fromhex(digest(c)) for c in contours)),active_edges=count,clip=list(clip),
                    changes=len(pos),changed_rows=len(set(y for y,x in pos)),plane_sha256=hx(data),
                    edge_steps=asteps,select_steps=ssteps,scan_and_store_steps=self.vm.steps,
                    used_ddi_fill=FILL[0] in self.execs,
                    core_math_entries_observed=sorted(k for k,row in self.bindings.items()
                                                       if int(row['target'],16) in self.execs),
                    safe=True, status=self.vm.regs()['r0'])

def ppm_from_plane(data):
    """Serialize actual RGB565 observations; no geometry or draw operation."""
    need(len(data)==PITCH*HEIGHT,"wrong local plane extent")
    pixels=bytearray()
    for row in range(HEIGHT):
        for rgb, in iter_unpack('<H',data[row*PITCH:row*PITCH+2*WIDTH]):
            pixels.extend(((rgb>>11)*255//31,((rgb>>5)&63)*255//63,(rgb&31)*255//31))
    return f'P6\n{WIDTH} {HEIGHT}\n255\n'.encode('ascii')+pixels

def oracle(contours, clip):
    """Independent nonzero winding point-in-polygon; sample the integer grid."""
    l,t,r,b=clip
    out=set()
    for j in range(t,b):
        edges=[]
        y=16*j
        for c in contours:
            for (x,v),(X,V) in zip(c,c[1:]+c[:1]):
                if min(v,V)<=y<max(v,V):
                    edges.append((Fraction(x)+Fraction((X-x)*(y-v),V-v),1 if V>v else -1))
        edges.sort()
        for i in range(l,r):
            if sum(w for crossing,w in edges if crossing<=i*16):
                out.add((i,j))
    return out

BOX=(0,0,WIDTH,HEIGHT)
RECT=((64,32),(320,32),(320,192),(64,192))
TRI=((64,32),(320,32),(224,192))
CONCAVE=((64,32),(320,32),(320,160),(224,160),(224,96),(144,96),(144,160),(64,160))
INNER=((96,64),(272,64),(272,144),(96,144))

def run(repo, decoded, modules):
    raster=Raster(repo,decoded,modules)
    cases={}
    for k,contours,clip in (
        ('rectangle',(RECT,),BOX),('oblique_triangle',(TRI,),BOX),
        ('reversed_triangle',(TRI[::-1],),BOX),('concave',(CONCAVE,),BOX),
        ('hole_opposite_winding',(RECT,INNER[::-1]),BOX),
        ('nested_same_winding',(RECT,INNER),BOX),
        ('clipped_triangle',(TRI,),(9,4,16,6)),
        ('disjoint_clip',(TRI,),(32,24,41,30)),
        ('horizontal_degenerate',(((64,32),(320,32),(144,32)),),BOX),
    ):
        cases[k]=raster.render(contours,clip)
    need(cases['reversed_triangle']['plane_sha256']==cases['oblique_triangle']['plane_sha256'],
         'winding reversal changed isolated exterior')
    need(cases['rectangle']['plane_sha256']==cases['nested_same_winding']['plane_sha256'],
         'same winding collapsed fill under nonzero rule')
    need(0<cases['hole_opposite_winding']['changes']<cases['rectangle']['changes'],
         'intentional hole not observed')
    return dict(schema='mf8-stock-ddi-polygon-spans-v1',base_commit=BASE,scope='component',
                native_system=False,native_atlas_frame=False,stock_api_surface=False,
                source_sha256=raster.original_rom,stock_text=raster.pins,
                arithmetic_imports=raster.bindings,cases=cases,
                surface=dict(width=WIDTH,height=HEIGHT,pitch=PITCH,format='RGB565'),
                release='BLOCKER 001 / NO_GO')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('repo',type=Path);p.add_argument('decoded',type=Path);p.add_argument('modules',type=Path)
    print(json.dumps(run(**vars(p.parse_args())),sort_keys=True))
