"""Calculate the admitted candidate cells of the isolated Atlas viewport grid."""
import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import struct

from map_open import as_reader, fea, need, profile
from replay_selector import pinned, public_vm

STACK = 0x12001000
DESC = 0x17000000
DB = 0x1137200
FRAME = 0x11000000


@dataclass(frozen=True)
class Grid:
    x: int
    y: int
    X: int
    Y: int
    dx: int
    dy: int
    nx: int
    ny: int

    def validate(self):
        need(self.x < self.X and self.y < self.Y and min(self.dx,self.dy,self.nx,self.ny)>0,
             "invalid grid geometry")
        # A deliberately narrow author-side guard avoids the ambiguous
        # extra candidate at an exactly aligned east/north limit.
        need((self.nx-1)*self.dx <= self.X-self.x < self.nx*self.dx and
             (self.ny-1)*self.dy <= self.Y-self.y < self.ny*self.dy,
             "grid size does not admit the upper bounds")
        need(self.nx*self.ny<=500_000 and all(-2**30 < a < 2**30 for a in
             (self.x,self.y,self.x+self.nx*self.dx,self.y+self.ny*self.dy)),
             "grid arithmetic outside reviewed range")
        return self

    def clamp(self,view):
        x,y,X,Y=view
        x,X=sorted((x,X))
        y,Y=sorted((y,Y))
        if self.X<x or X<self.x or self.Y<y or Y<self.y:
            return None
        return max(x,self.x),max(y,self.y),min(X,self.X),min(Y,self.Y)

    def snap(self,clamped):
        x,y,X,Y=clamped
        return ((x-self.x)//self.dx*self.dx+self.x,
                (y-self.y)//self.dy*self.dy+self.y,
                ((X-self.x)//self.dx+1)*self.dx+self.x,
                ((Y-self.y)//self.dy+1)*self.dy+self.y)

    def owner(self,x,y):
        self.validate()
        if not (self.x<=x<=self.X and self.y<=y<=self.Y):
            return None
        col,row=(x-self.x)//self.dx,(y-self.y)//self.dy
        if not (0<=col<self.nx and 0<=row<self.ny):
            return None
        return row*self.nx+col

    def cells(self,view):
        self.validate()
        q=self.clamp(view)
        if q is None:
            return ()
        x,y,X,Y=self.snap(q)
        return tuple((j-self.y)//self.dy*self.nx+(i-self.x)//self.dx
                     for j in range(y,Y,self.dy) for i in range(x,X,self.dx))


def mapped_runtime(root, vm_source):
    n=lambda i,h:pinned(root,"NavigationRem.dll",i,h)
    c=lambda i,h:pinned(root,"coredll.dll",i,h)
    blocks=(
        (0xfd1000,n(0,"91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9")),
        (0x10b4000,n(1,"87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751")),
        (0x10d7000,n(2,"f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3")),
        (0x1fa1000,c(0,"9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f")),
        (0x1fe1000,c(1,"9402bb655bc3b7331a00f1219ef647565bbe517c74aa0e41026885785867d1cd").ljust(420,b"\0")),
    )
    class Native(public_vm(vm_source)):
        def read(self,a,n):
            for b,raw in blocks:
                if b<=a<=b+len(raw)-n:
                    return raw[a-b:a-b+n]
            return super().read(a,n)
    return Native(blocks[0][1])


def stock_replay(root, vm_source):
    m=mapped_runtime(root,vm_source)
    def run(grid,view,clamped):
        desc=struct.pack("<8i",grid.x,grid.y,grid.X,grid.Y,grid.dx,grid.dy,grid.nx,grid.ny)+bytes(44)
        def setup(v):
            v.put(DB,struct.pack("<I",DESC))
            v.put(DESC,desc)
            v.put(FRAME,struct.pack("<4i",*view))
        m.run(b"",entry=0x1017510,allowed=(0x1017510,0x1017542),
              abi={"r4":FRAME,"r5":0},setup=setup)
        overlap=m.regs()["r0"]==0
        if clamped is None:
            return overlap,None
        def seed(v):
            setup(v)
            v.put(STACK+0x18,struct.pack("<4i",*clamped))
        m.run(b"",entry=0x10170ee,stop_at=0x1017150,allowed=(0x10170ee,0x101714c),
              allowed_extra=((0xff8910,0xff8914),(0x1fbf638,0x1fbf886)),
              abi={"r4":DESC,"r8":0,"r12":DESC+4},setup=seed,budget=4000)
        return overlap,(
                struct.unpack("<i",m.read(STACK+0x2c,4))[0],
                struct.unpack("<i",struct.pack("<I",m.val(m.ctx.registers["r13"])))[0],
                struct.unpack("<i",m.read(STACK+0x30,4))[0],
                struct.unpack("<i",m.read(STACK+0x38,4))[0])
    return run


def compare(g,replay):
    g.validate()
    x,y,X,Y=g.x,g.y,g.X,g.Y
    a,b=g.dx,g.dy
    views=((x,y,x,y),(X,Y,X,Y),(x-1,y-1,x-1,y-1),
           (x-1,y-1,x,y),(X,Y,X+2,Y+4),(x,y,x+a-1,y+b-1),
           (x,y,x+a,y+b),(x+a,y+b,x+a,y+b),(x+a-1,y+b-1,x+a,y+b),
           (X+1,Y+1,X+1,Y+1),(x,y,X,Y))
    results=[]
    for view in views:
        clamp=g.clamp(view)
        compatible,snapped=replay(g,view,clamp)
        need(compatible==(clamp is not None),"stock overlap mismatch")
        if clamp is not None:
            need(snapped==g.snap(clamp),f"stock viewport snap mismatch {g} {view} {clamp} {snapped} vs {g.snap(clamp)}")
        cells=g.cells(view)
        results.append({"viewport":view,"candidate_count":len(cells),
                        "first":cells[0] if cells else None,"last":cells[-1] if cells else None})
    return results


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--modules",type=Path,required=True)
    p.add_argument("--vm",type=Path,required=True)
    p.add_argument("--profile",action="append",required=True)
    a=p.parse_args()
    replay=stock_replay(a.modules,a.vm)
    results={}
    for q in a.profile:
        k,path=q.split("=",1)
        _,b=profile(k,Path(path))
        results[k]=[compare(Grid(*l["bounds"],*l["pitch"],*l["grid"]),replay)
                    for l in fea(as_reader(b),len(b))["levels"]]
    # Same extent partitioned with two independently chosen positive pitch sets.
    candidate_controls=[Grid(-101,-111,410,400,*pitch,*sz) for pitch,sz in
                        (((512,512),(1,1)),((160,128),(4,4)))]
    results["negative_origin_controls"]=[compare(g,replay) for g in candidate_controls]
    print(json.dumps({"release":"NO_GO","reports":results,
          "boundary":"native overlap and integer viewport snap; not optical reads or path to viewport"},indent=2))


if __name__=="__main__":
    main()
