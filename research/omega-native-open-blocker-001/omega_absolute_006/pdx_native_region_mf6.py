
"""Unmodified NaviDB sparse regional PDX selector, tested without file I/O.

The authentic arithmetic code plus the stock COREDLL integer helpers execute.
All reads supplied by the host between cuts are PDX fixtures. A null handle
stays null, and execution never enters a filesystem routine.
"""
from argparse import ArgumentParser
from bisect import bisect_left
from collections import Counter
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

from pdx_secondary_mf6 import BASE, ORIGINAL, TREE, need, original_categories

NAV = 0x11b1000
SECTIONS = (
    ('NaviDB.dll',0,NAV,'26bc4d4cbc30118e1a5d671231ecd2b562f72f3b796ed5841b7d1ee3e5692d8d'),
    ('NaviDB.dll',2,0x11c7000,'7b41b3db19934fe90aef289611a2f898e21ede8da4203e0075a66729cb62556c'),
    ('coredll.dll',0,0x1fa1000,'9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f'),
)
TABLE = 0x11bb9d4             # after actual object creation/initialisation not executed
KEYLOOP = 0x11bbc44
TERMINATOR = 0x11bbcbe
FINDBLOCK = 0x11bc1f0
ARITH = ((0x11c2db8,0x11c2dce), (0x1fbf638,0x1fbf6d2), (0x1fc3b60,0x1fc3c0a))
U32 = 2**32
MASK = U32-1


def s32(val):
    return val if val<2**31 else val-U32


def oracle(grid, x, y, table):
    ax,rx=divmod(x-grid.xmin,grid.dx)
    ay,ry=divmod(y-grid.ymin,grid.dy)
    ix=3*rx//grid.dx
    iy=3*ry//grid.dy
    keys=[]
    for n in table[ix*3+iy]:
        if n == -1:
            break
        tx,ty=divmod(n,5)
        keys.append((ax+tx-2,ay+ty-2))
    return ax*grid.ny+ay, 3*ix+iy, keys


class NativeRegion:
    def __init__(self,repo,modules):
        sys.path.insert(0,str(repo/TREE/'omega_absolute_005'))
        from pdx_primary_mf5 import pin
        from pdx_native_primary_mf5 import NativePDX
        self.primary=NativePDX(repo,modules)
        L=type(self.primary.v)
        sections={}
        self.pins={}
        for name,idx,adr,hexsh in SECTIONS:
            sections[adr]=pin(modules/name/f'section_{idx}.bin',hexsh).read_bytes()
            self.pins[f'{name}:{idx}']=hexsh
        from hashlib import sha256
        self.pins['one_road/s4_field_291.py']=sha256(
            (repo/TREE/'one_road/s4_field_291.py').read_bytes()).hexdigest()

        class V(L):
            def read(self,a,n):
                for base,raw in sections.items():
                    if base<=a<=base+len(raw)-n:
                        return raw[a-base:a-base+n]
                return super().read(a,n)

        self.v=V(sections[NAV])
        self.v.base=NAV
        self.node=self.primary.nodes
        self.arg=self.primary.args
        self.stack=self.primary.stack
        self.table=None

    def word(self,x):
        return self.v.val(self.v.ctx.registers[x])

    def fresh(self,category,xy):
        g=category.grid
        x,y=xy
        center=g.key(x,y)         # observe ordinary in-bounds requests only
        # ABI inputs not COM or resource readiness. Null file stays null.
        cfg=bytearray(0x34)
        for off,val in [(0x0c,g.dx),(0x10,g.dy),(0x18,g.ny),(0x1c,len(category.secondary)),
                        (0x2c,g.xmin),(0x30,g.ymin)]:
            cfg[off:off+4]=pack('<I',val&MASK)
        def setup(v):
            v.put(self.node,cfg)
            v.put(self.arg+0x1e8,pack('<IiiI',0,x,y,category.secondary_index[0]))
        registers={'r8':self.node,'r14':self.arg}
        self.v.run(b'',entry=TABLE,stop_at=FINDBLOCK,setup=setup,abi=registers,
                   allowed=(TABLE,0x11bbc9e),allowed_extra=ARITH,budget=1900,output_size=0)
        table=tuple(tuple(unpack_from('<12i',self.v.read(self.arg+0x14+48*i,48))) for i in range(9))
        need(all(a[0]==12 and all(-1<=v<=24 for v in a) for a in table),'unexpected stock offset table')
        if self.table is None:
            self.table=table
        need(table==self.table,'same immutable table changed')
        base,which,near=oracle(g,x,y,table)
        regs=self.v.regs()
        first_key=regs['r7']
        need(first_key==center==base and regs['r10']==which and regs['r5']==0,
             'first stock spatial key or null provider changed')
        need(unpack_from('<II',self.v.read(self.stack+0x10,8))==(len(category.secondary),3),
             'FindBlock mode/count not observed at actual call')
        native=[first_key]
        steps=self.v.steps

        # Each subsequent trip to the same call site is bounded independently.
        # Reuse actual decoded table and first native computed index, not a fake
        # FindBlock return. Stop at (never execute) FindBlock entry each time.
        tabbytes=b''.join(pack('<12i',*r) for r in table)
        def setup_next(v):
            setup(v)
            v.put(self.arg+0x14,tabbytes)
            v.put(self.stack+0x20,pack('<I',first_key))
        for j in range(1,12):
            is_end=table[which][j]==-1
            self.v.run(b'',entry=KEYLOOP,stop_at=TERMINATOR if is_end else FINDBLOCK,
                       setup=setup_next,abi=registers|{'r10':which,'r11':j},
                       allowed=(KEYLOOP,0x11bbc9e),allowed_extra=ARITH,budget=500,output_size=0)
            steps+=self.v.steps
            if is_end:
                break
            regs=self.v.regs()
            native.append(regs['r7'])
            need(regs['r5']==0 and unpack_from('<I',self.v.read(self.stack+0x14,4))[0]==3,
                 'isolated neighbor operation is not stock mode3')
        expected=[(a*g.ny+b)&MASK for a,b in near]
        need(native==expected,'stock key order differs from independent unsigned projection')
        return which,native,near,steps

    def find(self,idx,query,mode):
        from pdx_native_primary_mf5 import IDX, EQUAL, EXACT_MISS, RANGE, NEXT
        keys=[x[0] for x in idx]
        need(keys[0]<=query<=keys[-1] and keys==sorted(set(keys)),'bounded query range')
        ll=bisect_left(keys,query)
        inside=keys[ll]==query
        expected=ll if inside else (None if mode==3 else ll-1)
        lo,hi=0,len(keys)-1
        for step in range(1,50):
            j=(lo+hi)//2
            status,lo,hi,_=self.primary.step(IDX.pack(*idx[j]),query,mode,j,lo,hi,len(keys))
            if status==NEXT:
                continue
            if status==EXACT_MISS:
                need(expected is None,'wrong stock exact miss')
                return None,step
            need(status in (EQUAL,RANGE) and j==expected,'wrong stock bucket selection')
            self.primary.project(IDX.pack(*idx[j]),j)
            return idx[j],step
        raise ValueError('unresolved selection')


def edition(native,data):
    s=Counter()
    cases=[]
    for c in original_categories(data):
        if len(c.secondary)<3 or c.grid.nx<3 or c.grid.ny<3:
            continue
        # Use one independently fixed distinctive grid and a genuine original
        # location in it. No original coordinates or labels go into receipts.
        g=c.grid
        if g.xmin+g.dx*2>=g.xmax or g.ymin+g.dy*2>=g.ymax:
            continue
        d=[t for t,_ in c.secondary]
        a=next((v[0]+1 for v,w in zip(d,d[1:]) if w[0]-v[0]>1),None)
        if a is None:
            continue
        for ix,iy in product(range(3),repeat=2):
            v=(g.xmin+g.dx+(2*ix+1)*g.dx//6,
               g.ymin+g.dy+(2*iy+1)*g.dy//6)
            which,keys,neighbors,steps=native.fresh(c,v)
            need(which==3*ix+iy,'thirds selection mismatch')
            s['all_thirds_controls']+=1
            s['projected_neighbor_queries']+=len(keys)
            s['actual_instruction_steps']+=steps
            cases.append({'class':which,'native_candidate_count':len(keys)})
        for v in (c.secondary[0][1][0],c.secondary[-1][1][-1]):
            which,keys,neighbors,steps=native.fresh(c,(v.x,v.y))
            s['original_point_controls']+=1
            s['projected_neighbor_queries']+=len(keys)
            s['actual_instruction_steps']+=steps
            s['unclipped_neighbor_candidates']+=sum(not(0<=x<g.nx and 0<=y<g.ny)
                                                      for x,y in neighbors)
        w=c.secondary[0][1][0]
        exact=g.key(w.x,w.y)
        v,n=native.find(d,exact,3)
        need(v is not None and v[0]==exact,'original grid key did not exactly select its bucket')
        s['exact_mode3_positive']+=1
        s['native_directory_comparisons']+=n
        v,n=native.find(d,a,3)
        need(v is None,'sparse missing cell accepted as a hit')
        s['exact_mode3_negative']+=1
        s['native_directory_comparisons']+=n
        v,n=native.find(d,a,2)
        need(v is not None and v[0]<a,'mode2 negative should still bracket')
        s['different_mode2_predecessor']+=1
        s['native_directory_comparisons']+=n
        # Grid edges are ordinary queries. The native argument block is not
        # clipped here. No inference about later POI distance pruning.
        which,keys,neighbors,steps=native.fresh(c,(g.xmin,g.ymin))
        s['boundary_ordinary_controls']+=1
        s['native_passes_outside_neighbor_queries']+=sum(not(0<=x<g.nx and 0<=y<g.ny)
                                                          for x,y in neighbors)
        s['native_passes_wrapped_u32_keys']+=sum(x*g.ny+y<0 for x,y in neighbors)
        s['negative_out_of_grid_neighbor_alias_in_grid']+=sum(
            not(0<=x<g.nx and 0<=y<g.ny) and 0<=x*g.ny+y<g.nx*g.ny for x,y in neighbors)
        s['actual_instruction_steps']+=steps
        return {'category_code':c.code,'counts':dict(s),'subcell_cases':cases}
    raise ValueError('no original control category')


def experiment(repo, modules, iso):
    n=NativeRegion(repo,modules)
    from pdx_primary_mf5 import original_inputs
    runs={}; totals=Counter()
    for i in ORIGINAL:
        p,_,pins=original_inputs(repo,i,iso/f'CD_{i}.iso')
        runs[i]=edition(n,p)|{'input':pins}
        totals.update(runs[i]['counts'])
    return {'schema':'mf006-native-pdx-neighborhood-v1','base_commit':BASE,
            'totals':dict(totals),'originals':runs,'stock_neighbor_codes':n.table,
            'pins':n.pins,'release':'NO_GO','full_native_findblock':False,'native_file_read':False,
            'executed_stock_integer_helpers':True,'synthetic_success_status':False,
            'boundaries':'from exact original category scalars, to before real FindBlock/file operations; separate post-read cuts'}


if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    for f in ('repo','modules','iso'):
        p.add_argument(f,type=Path)
    a=p.parse_args()
    print(json.dumps(experiment(**vars(a)),sort_keys=True,indent=2))

