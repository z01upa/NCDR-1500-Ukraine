"""OEM geometry replay from original FEA cells plus independent synthetic controls."""
from pathlib import Path
import sys,hashlib,struct,json
from fea_records import Feature,decode,encode,cell,records,native_points
from tools.s4_field_291 import VM, STACK
if not __debug__:raise RuntimeError('requires Python assertions')
sha=lambda d:hashlib.sha256(d).hexdigest()
p=lambda n:struct.pack('<I',n)
code=Path(sys.argv[1]).read_bytes()

fea=Path(sys.argv[2]).read_bytes()
assert sha(code)=='91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9'

assert sha(fea)=='c5b602bc7b11b5788b7e7222593f7ec27391e695f563245398ddda5ac5c8e0eb'
ctx,src,heap,maskbase=0x17400000,0x17500000,0x17600000,0x10d9b94
class Linked(VM):
    def read(self,a,n):
        if 0xfd1000<=a and a+n<=0xfd1000+len(self.rom):
            return self.rom[a-0xfd1000:a-0xfd1000+n]
        return super().read(a,n)
def run(buf,index):
    r,end=decode(buf)
    n=len(r.points)
    alloc=[]
    def setup(v):
        for addr,d in ((ctx+4,p(src)),(src,buf),(STACK+0x34,p(0)),(STACK+0x3c,p(src)),(STACK+0x40,p(index)),(maskbase+index,bytes([1<<index])),(ctx+0x6c,bytes(68))):v.put(addr,d)
    def malloc(v):
        size=v.regs()['r4']
        assert size==8*n and not alloc
        alloc.append(size)
        v.set(v.ctx.registers['r0'],heap)
    mask=1<<index
    assert mask==(1<<index)
    hit=bool(r.mask & mask)
    v=Linked(code); trace=[]
    v.run(b'',entry=0x304b60a,abi={'r14':ctx},
          allowed=(0x304b60a,0x304b656),allowed_extra=((0x1013534,0x1013886),),
          stop_at=0x304b658 if hit else 0x304b740,
          copy_target=0xff87cc,copy_sites={pc:(1,1) for pc in (0x1013552,0x1013560,0x10135e4)},
          setup=setup,call_hooks={(0x1013690,0x101eef8):malloc},
          observer=trace.append,watch=((src,src+len(buf),'cell'),(ctx,ctx+0x100,'context'),(heap,heap+8*n,'geometry')),
          budget=500+100*n)
    assert v.regs()['r4']==int(not hit)
    assert v.read(ctx+4,4)==p(src+end)
    assert v.read(ctx+8,4)==p(end)
    h=v.read(ctx+0x6c,68)
    assert struct.unpack_from('<BBHiii',h)==(r.kind,r.flags,r.subtype,n,*r.anchor)
    assert h[16:16+len(r.label)]==r.label
    geom=None; bbox=None
    if hit:
        assert alloc==[n*8] and v.read(STACK+0x30,4)==p(heap)
        actual=v.read(heap,n*8)
        expected=b''.join(struct.pack('<ii',*pt) for pt in native_points(r))
        assert actual==expected
        geom=sha(actual)
        if r.kind!=195:
            xs,ys=zip(*(pt for pt in native_points(r) if pt!=(-18000000,-18000000)))
            bbox=struct.unpack_from('<4i',h,52)
            assert bbox==(min(xs),min(ys),max(xs),max(ys))
    else: assert not alloc
    reads={e['addr']-src for e in trace if 'cell' in e['provenance']}
    assert reads==set(range(end if hit else 17+min(len(r.label)+1,35)))
    return dict(kind=r.kind,points=n,label_bytes=len(r.label),encoded_size=end,mask=r.mask,index=index,
                native_filter_bit=mask,native_return=v.regs()['r4'],allocator_requests=alloc,
                consumed_bytes=end,record_sha256=sha(buf[:end]),stock_geometry_sha256=geom,
                native_bbox_match=True if bbox else None,sentinel_points=native_points(r).count((-18000000,-18000000)) if hit else None,steps=v.steps,
                reads_by_pc=sorted({e['pc'] for e in trace if 'cell' in e['provenance']}),
                geometry_writers=sorted({e['pc'] for e in trace if 'geometry' in e['provenance']}))

if __name__=='__main__':
    from collections import Counter
    states=[]
    for level in range(4):
        x,y,X,Y,dx,dy,nx,ny=struct.unpack_from('>8i',fea,100+76*level)
        for i in range(nx*ny):
            buf,num,*_=cell(fea,level,i)
            left=x+i%nx*dx; bottom=y+i//nx*dy
            right=left+dx;top=bottom+dy
            for off,end,f in records(buf,num):
                if all(left<=a<=right and bottom<=b<=top for a,b in f.points):continue

                k=next(ix for ix in range(4) if f.mask & (1<<ix))
                r=run(buf[off:end],k)
                assert r['native_return']==0 and r['native_bbox_match'] is True
                states.append(r['kind'])
    assert Counter(states)=={22:26,24:4,25:10,26:8}
    print(json.dumps(dict(native_exact_geometry_and_bbox_by_kind=dict(Counter(states)),stock_sha256=sha(fea),code_sha256=sha(code),scope='Host-adapted genuine decoder and bbox. Supplies host index and only its known one-hot byte; no resource initialization, cell selection, rendering or CID.'),sort_keys=True,indent=2))
