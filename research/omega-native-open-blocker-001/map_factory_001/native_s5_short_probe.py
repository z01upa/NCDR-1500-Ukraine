#!/usr/bin/env python3
"""Native small-distance and H6 control; read-only inputs, no author wire change."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys
import zipfile

H6_ARCHIVE='b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c'
H6_MP0='87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0'
H6_MEMBER='KHARKIV-PISOCHYN-NON-DRIVABLE.mp0lab'

def need(ok,msg):
    if not ok: raise ValueError(msg)

def hs(b):return sha256(b).hexdigest()
def p32(x):return struct.pack('<I',x&0xffffffff)
def u32(b,o=0):return struct.unpack_from('<I',b,o)[0]

def run(archive,reader,shape,modules,vm,root,standard):
    sys.path.insert(0,str(standard))
    from s5_common import NAV_DATA, layout, load_bound_file, sources
    from s5_stock_distance import CORE_CODE,METRIC,NAV_CODE,VM_PIN
    load_bound_file(vm,VM_PIN)
    m=runpy.run_path(str(vm))
    NODE,OUT,STACK=(m[x] for x in ('NODE','OUT','STACK'))
    nav=load_bound_file(modules/'NavigationRem.dll'/'section_0.bin',NAV_CODE)
    coredll=load_bound_file(modules/'coredll.dll'/'section_0.bin',CORE_CODE)
    data=load_bound_file(modules/'NavigationRem.dll'/'section_2.bin',NAV_DATA)
    ro=load_bound_file(modules/'NavigationRem.dll'/'section_1.bin','87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751')
    sections=((0x10d7000,data),(0x1fa1000,coredll))
    GEOM,META,ADDR=0x15000000,0x14000000,0x16000000
    class Lab(m['VM']):
        def read(self, a, n):
            for lo,b in sections:
                if lo<=a<=lo+len(b)-n:return b[a-lo:a-lo+n]
            return super().read(a,n)
    def leaf(row,addresses,abi,count,*,allowed=(),stop=None,setup=None,budget=3000):
        v=Lab(nav);v.base=0xfd1000
        b,_=v.run(row,entry=addresses[0],allowed=addresses,abi=abi,output_size=count,
            allowed_extra=allowed,setup=setup,budget=budget,
            **({} if stop is None else {'stop_at':stop}))
        return b,v
    def chords(xy):
        _,v=leaf(xy,METRIC[0],dict(r4=NODE,r5=NODE+12),0,allowed=METRIC[1:])
        return v.regs()['r0']
    def interpolate(xy,q):
        out,v=leaf(xy,(0x101f510,0x101f628),dict(r4=NODE,r5=NODE+12,r6=q,r7=OUT),12,allowed=METRIC)
        need(v.regs()['r0']==0,'native interpolation status')
        return out[:8],v.steps
    def stock_open_interval(provider_projection,q):
        ok=q<=u32(provider_projection,8)
        _,v=leaf(provider_projection,(0x101f2e0,0x101f2ea),dict(r9=NODE),0,
            stop=0x101f2ec if ok else 0x101f3e6,setup=lambda x:x.put(STACK+0x3c,p32(q)))
        need(ok or v.regs()['r0']==0xffffffff,'native guard')
        return ok
    def short_authored(L):
        # This is a bare authored RAW-RECORD fixture. It was never written into a map.
        packed,v=leaf(struct.pack('<HIHHI',0,0,0,1,L),(0x104d8a0,0x104d97a),
                     dict(r4=OUT,r5=1,r6=NODE),16)
        need(u32(packed,12)==L,'wrong stock-carried length')
        def init(v):
            v.put(META,bytes(0x34)+p32(GEOM));v.put(GEOM,packed)
        _,stem=leaf(b'',(0x101b428,0x101b44e),dict(r4=META,r5=0),0,setup=init)
        L2=stem.regs()['r0']
        need(L2==L,'small length not carried by stock getter')
        off=[]
        for q in range(2,7):
            _,v=leaf(b'',(0xffee0c,0xffee64),dict(r4=q),0,stop=0xffee66,
                setup=lambda v:v.put(STACK+0x28,p32(L2)))
            off.append(v.regs()['r4'])
        return dict(test_authored_length=L,normalized_word=u32(packed,12),signed_positive_getter=L2,
             interior_quantized_offsets_2_to_6=off,stock_offset_guard_accepts_0_through_L=[
                stock_open_interval(bytes(8)+p32(L2),q) for q in range(L+2)])
    short=[short_authored(l) for l in (2,3,4)]
    def maneuver(l):
        label=ro[0x10cc18c-0x10b4000:].split(b'\0',1)[0].decode('ascii')
        need('Mnvr-Dist (Meter)' in label,'named unit trace')
        _,v=leaf(p32(0)+p32(l),(0x108838a,0x10883cc),dict(r8=NODE,r14=META),0,stop=0x10883ce,
                setup=lambda v:v.put(META,b'\0'*8),
                allowed=((0xff8874,0xff887a),(0x1fc5340,0x1fc53aa),(0xff8880,0xff8886),
                       (0x1fc3da8,0x1fc407e),(0x10b3bc0,0x10b3bc6),(0x1fbf250,0x1fbf620),
                       (0xff885c,0xff8862),(0x1fbfe58,0x1fbff76)),budget=10000)
        a,b=struct.unpack_from('<dd',nav,0x10884c8-0xfd1000)
        got=v.regs()['r6']
        need(a==12.0 and b==39.37 and got==int((a*l)/b),'named manoeuvre metric conversion')
        return dict(caller_fixture=l,native_inches_per_input=a,native_inches_per_meter=b,
                    result_integer=got,steps=v.steps,cut='before trace emission',quantity='Mnvr-Dist (Meter)')
    converted=[maneuver(i) for i in (0,1,100,5280,12500,446027)]

    need(hs(archive.read_bytes())==H6_ARCHIVE,'wrong H6 archive')
    with zipfile.ZipFile(archive) as z: mp=z.read(H6_MEMBER)
    need(hs(mp)==H6_MP0,'wrong H6 MP0')
    h=sources(root,reader,shape); rows=layout(mp,h)
    parcel,e=19,24
    a,n,z=rows[parcel]
    page=h[1](mp[a:a+z],n)[1]
    pos,total,end=struct.unpack_from('<HHH',page,20)
    need(end-pos==14*total and total>e,'H6 physical S5 extent')
    wire=page[pos+14*e:pos+14*(e+1)]
    f,k,i,j,l=struct.unpack('<HIHHI',wire)
    subset=list(h[-1](page,parcel,h[-2]))
    h6=subset[e]
    need(h6[3]==l==1 and len(h6[4])==2 and not f&0x8000,'H6 pivot source does not match')
    def norm_init(v):
        v.put(OUT,bytes(0x78));v.put(OUT+0x64,p32(GEOM));v.put(OUT+0x6c,p32(ADDR))
        v.put(GEOM,bytes(300000));v.put(ADDR,bytes(100000));v.put(STACK+0x10,p32(0))
    meta,w=leaf(page,(0x104dbe8,0x104de88),dict(r4=OUT,r5=NODE,r6=NODE,r7=8),0x78,setup=norm_init,
                 allowed=((0x104d3f8,0x104d40c),(0x104d6f0,0x104dbe4),(0xff87cc,0xff87d2),
                         (0x1fcb2a4,0x1fcb436)),budget=18*len(page)+10000)
    need(w.regs()['r0']==0 and u32(w.read(u32(meta,0x34)+16*e+12,4))==l,'H6 normalization')
    at,ct,extent=struct.unpack_from('<HHH',page,40)
    sizes=(u32(meta,0x20)*12,u32(meta,0x28)*12,u32(meta,0x30)*10,u32(meta,0x38)*16,extent)
    buf=tuple((u32(meta,f),w.read(u32(meta,f),s)) for f,s in zip((0x1c,0x24,0x2c,0x34,0x5c),sizes) if s)
    def shape_init(v):
        for p,b in buf:v.put(p,b)
        v.put(META,meta);v.put(STACK+0x10,p32(META));v.put(STACK+0x38,p32(OUT))
    line,q=leaf(b'',(0x106066a,0x10607de),dict(r9=e,r13=3,r8=2),24,setup=shape_init,stop=0x10607e0)
    same=tuple(struct.unpack_from('<ii',line,t)for t in (0,12))==h6[4]
    need(q.regs()['r0']==2 and same,'native H6 vertices differ from independent reader')
    length=chords(line)
    out=[]
    for d in (0,1,30,60):
        xy,steps=interpolate(line,d)
        out.append(dict(local_caller_distance=d,byte_exact_xy_sha256=hs(xy),matches_first=xy==line[:8],
                     matches_last=xy==line[12:20],within_unmodified_h6_word=(d<=l),steps=steps))
    need(out[0]['matches_first'] and out[-1]['matches_last'] and not(out[2]['matches_first'] or out[2]['matches_last']),
         'local interpolation sanity')
    return dict(schema='omega_map_factory_001_native_short_length_1',original_map_files_written=False,
        hardware=False,live_provider=False,native_route=False,H26_tested=False,OEM_writer_proved=False,
        named_maneuver_unit_controls=converted,authored_short_length_wire_fixtures=short,
        h6_read_only_pivot=dict(archive_sha256=H6_ARCHIVE,mp0_sha256=H6_MP0,physical_key='0x00013018',
          stored_word=l,native_chord=length,independent_shape_match=same,wire_sha256=hs(wire),
          explicitly_separate_native_local_XY_calls=out))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('archive','reader','shape','modules','vm','root','standard'):p.add_argument(name,type=Path)
    print(json.dumps(run(**vars(p.parse_args())),indent=2,sort_keys=True))
