"""Pinned original BeNeLux FEA record -> stock coordinates -> detached DDI polygon pixels."""
from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
import sys

from stock_polygon_mf8 import BASE, BOX, HEIGHT, WIDTH, Raster, digest, hx, need, ppm_from_plane

PINS = {
    "omega_absolute_005/atlas_fea_paths_mf5.py": "20492768da61cd5aa47d2f8d3a2e5df2159c98a39ef9046d863b9bd884315bf7",
    "map_factory_003/native_atlas_mf3.py": "ae95622aee552b2c8070793fbb492b90b5c733f61a28e4873a6c729ca5d9e66d",
    "h22_process/author_bitstream.py": "bda62747dc5d3762126f6b7f8ef51e3af70f71d52b1b603aabacedb45fdc7b86",
}
ISO_FEA = "dd2f2c4e33c8d74dfd16b759b6280076176e2b9b3e2c2535f30761850d75508b"
SPECS = (
    (0,152,125,"bc3ceccf98f8d5c8db1a89a7008b0947b2046d0801db74c48f006ab050cf6edb"),
    (0,153,125,"46225034ac2e4f0e35286d297e2f76456a037dcca33bf122a35b3897134440fc"),
    (0,108725,14,"ea8e672def63332a1560fc7c473aedee38185666f44d45c5aa8162b777d30f18"),
    (0,108725,14,"d996008098710b623da942746929025448c39805e6300c024c6f2e048c748324"),
    (0,113532,90,"467b66dfcafc2401a77e093014e8c1bee2315762b3846c6f5e0d43d4641d3fac"),
    (0,116747,95,"81b2c22bd7c54eea3870a6432a0a27a43cac070b271350281a525cb7bebc32c5"),
)
TREE = "research/omega-native-open-blocker-001"
OUT, NODE, STACK = 0x11000000,0x10000000,0x12001000
HEADER, DISP, OBJXY = (0x17000000+x*0x10000 for x in (0,1,4))
V,D,ROT,WND=(0x16000000+x*0x100 for x in range(4))
ROUTE=((0xfd1000,0x10b3fff),(0x1fa1000,0x1fe0fff))

class View:
    """Actual fixed-point leaf gets numeric window parameters only."""
    def __init__(self,points, *, pan=(0,0), magnification=1, quarters=0):
        need(quarters in (0,1,2,3) and magnification in (1,2), "unreviewed viewport")
        self.cx,self.cy=tuple((min(a)+max(a))//2+p for a,p in zip(zip(*points,strict=True),pan,strict=True))
        self.extent=max(16,2*max(max(c)-min(c) for c in zip(*points,strict=True)))//magnification
        need(0<self.extent<1_600_000,"oversized local viewport")
        self.turn=quarters
        self.cosine,self.sine=((32768,0),(0,32768),(-32768,0),(0,-32768))[quarters]
        # Stock screen inversion uses 209, not the independent lab plane height.
        self.ox,self.oy=WIDTH//2,209-HEIGHT//2

    def init(self,v):
        state=bytearray(64)
        state[0x20:0x28]=struct.pack('<II',WND,D)
        state[0x3c:]=struct.pack('<I',ROT)
        v.put(V,state)
        v.put(D,struct.pack('<4i',self.extent,self.extent,self.cx,self.cy))
        v.put(ROT,struct.pack('<6i',0,0,self.cosine,self.sine,self.ox,self.oy))
        v.put(WND,struct.pack('<4i',self.oy,self.ox,HEIGHT,WIDTH))

    def vertices(self,vm,world):
        out=[]
        steps=0
        for x,y in world:
            vm.run(struct.pack('<2i',x,y),entry=0x104bbb4,allowed=(0x104bbb4,0x104be78),
                  allowed_extra=ROUTE,abi=dict(r4=V,r5=NODE,r6=OUT),setup=self.init,budget=2500,output_size=8)
            actual=struct.unpack('<2i',vm.read(OUT,8))
            def trunc(n,d):return (-1 if n<0 else 1)*(abs(n)//d)
            dx=trunc((x-self.cx)*WIDTH,self.extent)
            dy=trunc((y-self.cy)*HEIGHT,self.extent)
            rx,ry=((dx,dy),(-dy,dx),(-dx,-dy),(dy,-dx))[self.turn]
            expected=(self.ox+rx,209-self.oy-ry)
            need(vm.regs()['r0']==0 and actual==expected,f"native screen projection disagrees: {actual=} {expected=}")
            steps+=vm.steps
            out.append(actual)
        return tuple(out),steps

def stock_shape_class(vm, header, view, screen):
    mode=struct.unpack_from('<B',header)[0]
    def prep(v):
        view.init(v)
        v.put(HEADER,header)
        v.put(DISP,bytes(96))
    vm.run(b"",entry=0x104b8b8,stop_at=0x104b900,allowed=(0x104b8b8,0x104b8fe),
           abi=dict(r4=V,r5=HEADER,r6=DISP),setup=prep,budget=1000,output_size=0)
    head=bytearray(vm.read(DISP,96))
    need((head[0:4],head[0x38])==(header[4:8],mode),"original display prefix missing")
    prefix=vm.steps
    head[0x8:0xc]=struct.pack('<I',OBJXY)
    # The type/point/header fixture is a caller ABI buffer, not a graphic object.
    # Execute actual flag-classification including actual anchor projection.
    def setup(v):
        view.init(v)
        v.put(HEADER,header)
        v.put(DISP,head)
    vm.run(b"",entry=0x104b90a,stop_at=0x104b966,allowed=(0x104b90a,0x104b964),
           allowed_extra=ROUTE,abi=dict(r12=HEADER,r11=DISP,r8=V),setup=setup,budget=3500,output_size=0)
    took=vm.steps
    result=vm.read(DISP,96)
    field,=struct.unpack_from('<I',result,4)
    need(field==bool(header[1]&1),"unexpected stock anchor/classification choice")
    if not field:
        return dict(dispatch_mode=field, display_prefix_steps=prefix,classification_steps=took,
                    wrapper_not_called=True)
    points=b''.join(struct.pack('<2i',*p) for p in screen)
    def dispatch(v):
        v.put(DISP,result)
        v.put(HEADER,struct.pack('<4I',DISP,0,0,0))
        v.put(OBJXY,points)
    vm.run(b"",entry=0x104afd2,stop_at=0x1078180,allowed=(0x104afd2,0x104aff0),
           abi=dict(r14=HEADER,r13=0,r11=len(screen)),
           setup=dispatch,budget=100,output_size=0)
    regs=vm.regs()
    need((regs['r4'],regs['r5'])==(OBJXY,len(screen)) and vm.read(OBJXY,len(points))==points,
         "actual wrapper operands are not viewport vertices")
    return dict(dispatch_mode=field,display_prefix_steps=prefix,classification_steps=took,dispatch_steps=vm.steps,
                wrapper_entry='0x1078180',wrapper_not_called=True,bound_actual_argv=True)

def run(repo,decoded,modules,bnl,private_ppm_dir=None):
    h=repo/TREE
    for name,pin in PINS.items():
        need(hx((h/name).read_bytes())==pin,"wrong fixed Atlas helper")
    sys.path.insert(0,str(h/'omega_absolute_005'))
    from atlas_fea_paths_mf5 import load, stop_before_allocation, stock_xy
    m3,_,from_iso,cells,raw_records,fea,as_reader,iso_pins=load(repo)
    raw=from_iso("7184",bnl)
    need(hx(raw)==ISO_FEA,"wrong source FEA")
    vm,_=m3.runtime(repo,modules)
    raster=Raster(repo,decoded,modules)
    sys.path[:0]=[str(h/'genesis_001'),str(h/'h22_process')]
    from native_physical import vm_support
    _,make_stream,unpack_zmember,_,native_out,native_stack=vm_support(h,h/'one_road',decoded)
    cell_evidence={}
    ids={(L,cell,typ,h):None for L,cell,typ,h in SPECS}
    for L,l in enumerate(fea(as_reader(raw),len(raw))['levels']):
        if L!=0:continue
        listed={c for k,c,t,s in SPECS if k==L}
        for i,a,z,plain,n in cells(raw,l):
            if i not in listed:continue
            packed=raw[a:z]
            if len(packed)==len(plain):
                evidence=dict(raw_equal_extent=True,stock_inflate_not_applicable=True)
            else:
                evidence=unpack_zmember(make_stream,native_out,native_stack,packed,len(plain))
                need(evidence['output_sha256']==hx(plain) and evidence['packed_sha256']==hx(packed),
                     "original component inflate doesn't match the cell handed to projection")
            cell_evidence[str(i)]=dict(stored_sha256=hx(packed),logical_sha256=hx(plain),**evidence)
            for typ,flags,sub,num,x,y,mask,begin,s,e in raw_records(plain,n):
                row=plain[begin:e]
                row_id=L,i,typ,hx(row)
                if row_id in ids:
                    need(flags==3 and mask==15 and row[s-begin:]==plain[s:e],"unexpected original consensus")
                    need(not ids[row_id],"duplicate pinned baseline geometry")
                    ids[row_id]=(row,typ,flags,mask,hx(plain),len(plain),len(raw[a:z]))
    need(all(ids.values()),"could not locate all preselected exact original records")
    proofs={}
    if private_ppm_dir is not None:
        private_ppm_dir.mkdir(mode=0o700)
    for key,rowinfo in ids.items():
        row,typ,flags,mask,cellsha,raw_n,packed_n=rowinfo
        header,at,nsteps=stop_before_allocation(vm,row,1)
        cnt,=struct.unpack_from('<I',header,4)
        world,decode=stock_xy(vm,row[at:],cnt,header)
        view=View(world)
        screen,psteps=view.vertices(vm,world)
        need(len(set(screen))>=3,"projected original ring collapsed")
        q=stock_shape_class(vm,header,view,screen)
        pix=raster.render((tuple((x*16,y*16) for x,y in screen),),BOX)
        need(pix['changes']>0,"original ring failed to change pixels")
        # No failed native state is injected: only detached geometry and a
        # one-bit local contrast which does not write the pinned file.
        negative=bytearray(header);negative[1]&=~1
        n=stock_shape_class(vm,negative,view,screen)
        if private_ppm_dir is not None:
            path=private_ppm_dir/(key[-1]+'.ppm')
            with path.open('xb') as capture:
                capture.write(ppm_from_plane(raster.last_plane))
        need(n['dispatch_mode']==0,"flag-negative unexpectedly kept polygon route")
        L,cell,_,digest_=key
        proofs[digest_]=dict(level=L,cell=cell,kind=typ,flags=flags,mask=mask,logical_cell_sha256=cellsha,
                             logical_cell_bytes=raw_n,stored_cell_bytes=packed_n,original_count=cnt,
                             original_header_steps=nsteps,original_decoder=decode,projection_steps=psteps,
                             projected_sha256=digest(screen),dispatch=q,local_flags_only_negative=n,
                             software_raster=pix)
    return dict(schema='mf8-original-fea-to-stock-component-pixels-v1',base_commit=BASE,
                source_iso_sha256=iso_pins["7184"],source_fea_sha256=ISO_FEA,
                original_cells=cell_evidence,cases=proofs,actual_software_ddi_pixels=sum(x['software_raster']['changes'] for x in proofs.values()),
                component_only_lab_surface=True, stock_atlas_component_wrapper_invoked=False,
                stock_atlas_live_surface=False, native_cid=False, live_open=False,
                bridge="detached actual projected vertices converted exactly to XY 28.4; caller clip/ink not OEM style",
                release='BLOCKER 001 / NO_GO')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for f in ('repo','decoded','modules','bnl'):
        p.add_argument(f,type=Path)
    p.add_argument('--private-ppm-dir',type=Path,help='new private directory; not for git')
    print(json.dumps(run(**vars(p.parse_args())),sort_keys=True))
