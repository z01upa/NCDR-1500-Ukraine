#!/usr/bin/env python3
"""Read-only native replay on physical S5 words from two pinned author MP0s.

No optical media, live provider, route, SetDestination, or firmware boot. The
short replay uses checked, unchanged Siemens SH-4 instructions with real
normalized data between local functions. Caller buffers and registers are
explicitly initialized for these isolated ABI boundaries.
"""
from __future__ import annotations

import argparse
from decimal import Decimal, localcontext, ROUND_FLOOR
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

EDGE = struct.Struct('<HIHHI')
XY = struct.Struct('<ii')
P32 = struct.Struct('<I')
PI_DEC = Decimal('3.141592653589793238462643383279502884197169399375105820974944592307816406286')
SCOPE = ('author-osm-control', 'synthetic-codec-control', 'h26-author')
H26 = '824ec2a50abba48c3657e8c894bba4d16c3dcb765140dad8b2298c7e0130b642'
FAMILY = 'map-factory-002-native-author-metric-v1'


def need(ok, why):
    if not ok:
        raise ValueError(why)


def hs(b):
    return sha256(b).hexdigest()


def p32(n):
    return P32.pack(n & 0xffffffff)


def u32(b, at=0):
    return P32.unpack_from(b, at)[0]


def i32(n):
    return (n + (1 << 31)) % (1 << 32) - (1 << 31)


def cdiv(a, b):
    need(b != 0, 'zero divisor outside tested domain')
    return (abs(a) // abs(b)) * (-1 if (a < 0) != (b < 0) else 1)


def f32(n):
    return struct.unpack('<f',struct.pack('<f',n))[0]


def xy_reference(points,offset,chord):
    """Independent numerical reading of the isolated 0x0101F510 leaf.

    The divisor is max(stock chord, caller offset). SH-4 divides and
    multiplies in binary32, adds binary32 to the first point, then adds a
    binary64 +0.5 and truncates (those are separate floating operations).
    """
    need(chord>0,'zero native chord outside qualified interpolation domain')
    ratio = f32(f32(offset)/f32(max(chord,offset)))
    return tuple(int(f32(f32(a)+f32(f32(b-a)*ratio))+0.5)
                 for a,b in zip(points[0],points[1]))


def key(s):
    p, e = (int(v, 0) for v in s.split(':'))
    need(0 <= p < 1 << 20 and 0 <= e < 1 << 12, 'physical parcel:edge outside key width')
    return p, e


def hexkey(k):
    p, e = k
    return f'0x{(p << 12) | e:08x}'


def straight_decimal(points):
    """An independent Decimal evaluation of MAP FACTORY 001, not a writer."""
    need(len(points) == 2 and points[0] != points[1], 'not a nondegenerate straight edge')
    (x0, y0), (x1, y1) = points
    need(all(-18000000 <= a <= 18000000 for a in (x0, x1))
         and all(0 <= a <= 9000000 for a in (y0, y1))
         and abs(x1-x0) <= 18000000, 'outside studied straight coordinate domain')
    with localcontext() as c:
        c.prec = 60
        rad = PI_DEC / 18000000
        theta = Decimal((y0+y1)//2) * rad
        v, t = Decimal(1), Decimal(1)
        for j in range(1, 65):
            t *= -(theta*theta) / ((2*j)*(2*j-1))
            v += t
        X = Decimal(6378137) * abs(x1-x0) * v
        Y = Decimal('6356752.3') * abs(y1-y0)
        f = (X*X + Y*Y).sqrt() * rad * Decimal(3937) / 1200
        n = int((f + Decimal('0.5')).to_integral_value(rounding=ROUND_FLOOR))
        near = min(f - n + Decimal('0.5'), n + Decimal('0.5') - f)
        need(0 < n <= 0x7fffffff and near > Decimal('1e-45'), 'invalid or ambiguous S5 candidate rounding')
        return n, near


class Native:
    def __init__(self, modules, vm, standard):
        sys.path.insert(0, str(standard))
        import native_s5_consumers as prev
        from s5_common import NAV_DATA, load_bound_file, native, table_from_module
        from s5_stock_distance import CORE_CODE, METRIC, NAV_CODE, VM_PIN
        load_bound_file(vm, VM_PIN)
        m = runpy.run_path(str(vm))
        self.NODE, self.OUT, self.STACK = (m[x] for x in ('NODE','OUT','STACK'))
        self.abi = prev
        self.nav = load_bound_file(modules/'NavigationRem.dll'/'section_0.bin', NAV_CODE)
        self.data = load_bound_file(modules/'NavigationRem.dll'/'section_2.bin', NAV_DATA)
        ro = load_bound_file(modules/'NavigationRem.dll'/'section_1.bin', prev.NAV1)
        coredll = load_bound_file(modules/'coredll.dll'/'section_0.bin', CORE_CODE)
        self.stock_fingerprints = dict(nav_text_sha256=NAV_CODE, nav_ro_sha256=prev.NAV1,
            nav_data_sha256=NAV_DATA, coredll_text_sha256=CORE_CODE, harness_sha256=VM_PIN)
        self.metric = METRIC
        self.model = native
        self.cos_table = table_from_module(modules)
        sections = ((0x10d7000, self.data), (0x1fa1000, coredll))
        class Lab(m['VM']):
            def read(self, a, n):
                for lo, b in sections:
                    if lo <= a <= lo+len(b)-n:
                        return b[a-lo:a-lo+n]
                return super().read(a, n)
        self.Lab = Lab
        self.tables = [self.speed_table(i) for i in range(4)]

    def leaf(self, row, cut, abi, count, *, stop=None, allowed=(), setup=None, budget=3000, watch=()):
        v = self.Lab(self.nav)
        v.base = 0xfd1000
        out = []
        data, _ = v.run(row, entry=cut[0], allowed=cut, abi=abi, output_size=count,
            allowed_extra=allowed, setup=setup, budget=budget, watch=watch,
            observer=out.append if watch else None, **({} if stop is None else {'stop_at': stop}))
        return data, v, out

    def speed_table(self, mode):
        P = self.abi
        _, v, _ = self.leaf(b'', P.SPEED_INIT, dict(r4=mode), 0,
                            allowed=P.DIV_LEAVES,budget=15000)
        words = struct.unpack_from('<16i', self.data, P.BASESPEED-0x10d7000+mode*64)
        d = tuple(cdiv(i*5280+1800,3600) for i in words)
        q = tuple(cdiv(n,2) for n in d)
        t = v.read(P.TABLE, 128)
        need(struct.unpack('<32i', t) == d+q and u32(v.read(0x10dd8e0,4)) == P.BASESPEED+mode*64,
             'independent speed table or selector mismatch')
        return t, d, q

    def norm(self, page):
        P = self.abi
        OUT, NODE, STACK = self.OUT, self.NODE, self.STACK
        def put(v):
            v.put(OUT, bytes(0x78))
            v.put(OUT+0x64, p32(P.GEOM))
            v.put(OUT+0x6c, p32(P.ADDR))
            v.put(P.GEOM, bytes(300000))
            v.put(P.ADDR, bytes(100000))
            v.put(STACK+0x10, p32(0))
        meta,v,_ = self.leaf(page,P.NORM,dict(r4=OUT,r5=NODE,r6=NODE,r7=8),0x78,
                               setup=put,allowed=P.MEM_NORM,budget=18*len(page)+10000)
        need(v.regs()['r0'] == 0, 'native normalizer did not return zero')
        start, count, extent = struct.unpack_from('<HHH', page, 40)
        n = u32(meta, 0x60)
        a5, m5 = u32(meta, 0x34), u32(meta, 0x38)
        need(n == count and (not n or v.read(u32(meta,0x5c),extent)==page[start:start+extent]),
             'stock S10 extent differs from physical readback')
        sizes = (u32(meta,0x20)*12,u32(meta,0x28)*12,u32(meta,0x30)*10,m5*16,extent)
        bufs = tuple((u32(meta, f),v.read(u32(meta,f),s))
                     for f,s in zip((0x1c,0x24,0x2c,0x34,0x5c),sizes) if s)
        return meta,bufs,v.read(a5,16*m5),v.steps

    def stock_vertices(self, norm, e, n):
        P = self.abi
        OUT, STACK = self.OUT,self.STACK
        meta, buf, _, _ = norm
        def init(v):
            for a, b in buf: v.put(a,b)
            v.put(P.META, meta)
            v.put(STACK+0x10,p32(P.META))
            v.put(STACK+0x38,p32(OUT))
        out,v,_ = self.leaf(b'',(0x106066a,0x10607de),dict(r9=e,r13=3,r8=n),12*n,setup=init,
                            stop=0x10607e0,budget=120000)
        need(v.regs()['r0'] == n,'stock vertex count mismatch')
        return out, v.steps

    def pack_score(self,norm,k,flags,word):
        P = self.abi
        e = k[1]
        meta,buf,packed_s5,_ = norm
        need(u32(packed_s5,16*e+12) == word,'native normalized S5 word mismatch')
        OUT, STACK = self.OUT,self.STACK
        c, comp = (flags>>3)&15,flags&7
        all_modes = []
        select = struct.unpack_from('<10I',self.data,0x10da8b0-0x10d7000)
        fac = struct.unpack_from('<8i',self.data,0x10da870-0x10d7000)
        addr_watched = u32(meta,0x34)+16*e+12
        base_pack = None
        for mode,(table,ds,bias) in enumerate(self.tables):
            d = ds[c]
            if d == 0:
                all_modes.append(dict(mode=mode,refused_zero_divisor=True,opt_score_count=0))
                continue
            def init(v):
                for a,b in buf: v.put(a,b)
                v.put(P.META, meta)
                v.put(STACK+0x10,p32(P.META))
                v.put(P.TABLE,table)
                v.put(OUT,b'\xa5'*0x34+b'\x93'*8)
            pack,v,tr = self.leaf(b'',P.PACK,dict(r8=OUT,r10=(k[0]<<12)|k[1]),0x3c,setup=init,
                 stop=0xffbac2,allowed=(P.GET,*P.DIV_LEAVES),budget=10000,
                 watch=((addr_watched,addr_watched+4,'normalized_S5_word'),(OUT+8,OUT+16,'projected_length_and_cost')))
            quotient = cdiv(i32(word+bias[c]), d)
            narrow = (quotient&0xffff) or 1
            need((u32(pack,4)&127)==(flags&127)
                  and u32(pack,8)==word and struct.unpack_from('<HH',pack,12)==(narrow,narrow)
                  and pack[0x34:]==b'\x93'*8,'native projected or short word mismatch')
            required={('0x0101B434','READ'),('0x00FFBA8A','WRITE'),('0x00FFBAC0','WRITE')}
            need(required <= {(r['pc'],r['kind']) for r in tr},
                 'native provenance: stock reader did not load S5 then write projected words')
            if mode == 0:
                base_pack = pack[:0x34]
            score = []
            cut=(0x1096fe0,0x1097062)
            for opt, mask in enumerate(select):
                for side in (0,1):
                    w=narrow<<4
                    s=(w if mask&1 else 0)
                    if mask&2: s+=cdiv(i32(w*d),ds[0])
                    if mask&0x20: s=i32(fac[comp]*s)>>4
                    ref=(max(16,s)+8)>>4
                    _,q,_=self.leaf(pack[:0x34],cut,dict(r4=self.NODE,r5=side,r6=opt),0,
                         setup=lambda b:b.put(P.TABLE,table),allowed=P.DIV_LEAVES)
                    need(q.regs()['r0']==ref,'local cost scoring differed from independent integer reference')
                    score.append((opt,side,mask,ref))
            all_modes.append(dict(mode=mode,speed_divisor=d, rounding_bias=bias[c],quotient=quotient,
                  cost16_native=narrow,raw_u32_read=word,exact_score_sha256=hs(json.dumps(score).encode()),
                  opt_score_count=len(score),signed32_add_wrap=word+bias[c]>0x7fffffff,pack_steps=v.steps,
                  below_short_cost_min=quotient<=0,above_short_cost_max=quotient>65535))
        need(base_pack is not None,'mode 0 stock output unavailable for independent leaves')
        return base_pack,all_modes

    def unit(self,packed,word):
        _,v,_ = self.leaf(packed,(0x107d8e0,0x107d932),dict(r8=self.NODE),0,stop=0x107d934,
              allowed=((0x10b3d34,0x10b3d3a),(0x1fc2084,0x1fc20a2),(0xff8880,0xff8886),
                       (0x1fc3da8,0x1fc407e)))
        x = u32(v.read(self.STACK+0x2c,4))
        factor = struct.unpack_from('<d',self.nav,0x107db20-0xfd1000)[0]
        need(factor==0.3048 and x==int(word*factor),'native unit conversion mismatch')
        return x

    def guard(self,packed,q):
        P=self.abi
        ok=q<=u32(packed,8)
        _,v,_=self.leaf(packed,P.DECISION,dict(r9=self.NODE),0,
                       setup=lambda x:x.put(self.STACK+0x3c,p32(q)),stop=P.PASS if ok else P.DENY)
        need(ok or v.regs()['r0']==0xffffffff,'stock upper-bound block did not take real -1 branch')
        return ok

    def qoffset(self,q,n):
        _,v,_=self.leaf(b'',self.abi.ADDR_OFF,dict(r4=q),0,stop=0xffee66,
                        setup=lambda x:x.put(self.STACK+0x28,p32(n)))
        k=v.regs()['r4']
        need(k==(q-1)*n//6,'stock class offset disagrees with independent integer reference')
        return k

    def chord(self,src, points):
        _,v,_=self.leaf(src,self.metric[0],dict(r4=self.NODE,r5=self.NODE+12),0,
                        allowed=self.metric[1:])
        L=v.regs()['r0']
        need(L==self.model(*points,self.cos_table),'native chord differs from independent integer Q13 model')
        return L

    def xy(self,line,offset):
        out,v,_=self.leaf(line,(0x101f510,0x101f628),
                  dict(r4=self.NODE,r5=self.NODE+12,r6=offset,r7=self.OUT),12,allowed=self.metric)
        need(v.regs()['r0']==0,'stock XY did not return success')
        return out

    def interpolation(self,line,packed,points,word):
        # The proven encoding here only covers straight edges. Both endpoint
        # samples are interpreted by native geometry. The offset==L boundary
        # is authorized by the S5 guard, not assumed to mean XY==last.
        chord=self.chord(line,points)
        qtables={q:self.qoffset(q,word) for q in range(2,7)}
        cuts=sorted({0,1,word//2,word-1,word,*qtables.values()})
        paths={}
        for q in cuts:
            need(self.guard(packed,q),'path sample outside native S5 bound')
            z=self.xy(line,q)
            xy=XY.unpack_from(z)
            need(xy==xy_reference(points,q,chord),
                 f'native XY differs from independent float32 and float64 oracle at offset {q}')
            if all(x>=0 for x in points[0]+points[1]):
                if q==0:
                    need(xy==points[0],'stock position at zero is not the first point')
                if q>=chord:
                    need(xy==points[1],'stock geometric endpoint did not clamp')
            paths[q] = dict(offset=q,xy_sha256=hs(z[:8]),at_start=xy==points[0],
                            at_end=xy==points[1])
        need(not self.guard(packed,word+1),'stock admitted S5+1')
        need(not self.guard(packed,0xffffffff),'stock admitted unsigned max')
        return dict(native_q13_chord=chord,stock_S5_bound_accepts_L=True,
          stock_S5_bound_rejects_L_plus_1_and_uint32_max=True,
          stock_derived_offsets_q2_to_q6=[qtables[q] for q in range(2,7)],
          every_sample_matches_f32_f64_XY_oracle=True,
          xy_at_stored_L_is_last=paths[word]['at_end'],xy_samples=list(paths.values()))


def scan(before,after,scope, controls,pairs, modules,reader,shape,vm,root,standard, before_sha,after_sha):
    need(scope in SCOPE, 'scope')
    sys.path.insert(0,str(standard))
    from s5_common import layout,sources,load_bound_file
    h=sources(root,reader,shape)
    a=load_bound_file(before,before_sha)
    b=load_bound_file(after,after_sha)
    need((scope=='h26-author')==(before_sha==H26),'scope cannot claim or silently rename H26')
    bad=f'stock-readback caller requires an actually authored before/after pair, not one file'
    need(a!=b and before!=after,bad)
    need(a[64:84]==b[64:84], 'MP0 +64 compatibility bytes changed')
    al,bl=layout(a,h),layout(b,h)
    need(len(al)==len(bl),'parcel count changed')
    abi=Native(modules,vm,standard)
    checks_by_parcel={}
    @lru_cache(maxsize=8)
    def pages(p):
        need(0<=p<len(bl),'parcel not found')
        *_,rootA,rawA,nA=h[2].unpack_from(a,114+p*h[2].size)
        *_,rootB,rawB,nB=h[2].unpack_from(b,114+p*h[2].size)
        need(a[114+p*h[2].size:114+p*h[2].size+16]==b[114+p*h[2].size:114+p*h[2].size+16],
             'catalog bounds in changed parcel were not preserved')
        old=h[1](a[rootA:rootA+nA],rawA)[1]
        new=h[1](b[rootB:rootB+nB],rawB)[1]
        x,n,end=struct.unpack_from('<HHH',new,20)
        need(len(old)==len(new) and old[:x]==new[:x] and old[end:]==new[end:]
             and end-x==n*14 and 46<=x<=end<=len(new),'non-S5 parcel section changed or bad bounds')
        need(all(old[s:s+10]==new[s:s+10] for s in range(x,end,14)),
             'S5 non-length bytes changed')
        arr=list(h[-1](new,p,h[-2]))
        need(len(arr)==n,'independent S0/S2/S5/S10 reader row total mismatch')
        norm=abi.norm(new)
        meta,buf,normalized_w,steps=norm
        need(len(normalized_w)==16*n,'native count of normalized S5 records')
        checked=[]
        for j,(idx,flags,opaque,stored,full,_) in enumerate(arr):
            needed,_=straight_decimal(full)
            need(idx==j and needed==stored==u32(new,x+14*j+10)==u32(normalized_w,16*j+12),
                f'physical/normalized/Decimal mismatch parcel {p} S5 {j}')
            checked.append(p32(stored))
        checks_by_parcel[p]=dict(parcel=p, normalized_S5_count=n,
                                 little_endian_words_sha256=hs(b''.join(checked)))
        return old,new,x,n,arr,norm

    cases = {}
    for k in sorted(set(controls)|{k for pair in pairs for k in pair}):
        p,e=k
        old,new,x,n,expected,norm=pages(p)
        need(0<=e<n,'edge not found')
        at=x+14*e
        wire=new[at:at+14]
        f,opaque,u,v,L=EDGE.unpack(wire)
        old_word=u32(old,at+10)
        q=expected[e]
        need(q[:4]==(e,f,opaque,L),'wire S5 disagrees with independent parser')
        host=q[4]
        n_pts=len(host)
        calc,half_margin=straight_decimal(host)
        need(calc==L and old_word!=L,'not freshly compiled using the demonstrated straight length model')
        pts,s=abi.stock_vertices(norm,e,n_pts)
        stock=tuple(XY.unpack_from(pts,j) for j in range(0,len(pts),12))
        need(stock==host,'stock full shape differs from independent S0/S2/S10 reconstruction')
        pkg,modes=abi.pack_score(norm,k,f,L)
        after_ux=abi.interpolation(pts,pkg,stock,L)
        unit=abi.unit(pkg,L)
        cases[k]=(dict(physical_key=hexkey(k), parcel=p, s5=e, original_word=old_word,
           authored_word=L, wire_s5_sha256=hs(wire), independent_Decimal_word=calc,
           distance_from_round_half_tie=f'{half_margin:.12e}',vertices=n_pts,flags=f,
           full_xy_sha256=hs(b''.join(XY.pack(*pt)for pt in stock)),
           source_class=(f>>3)&15, native_norm_steps=norm[-1],native_geometry_steps=s,
           decoded_full_shape_matches=True,native_meters_truncated=unit,
           native_packed_length_matches=True,stock_cost_modes=modes,native_positions=after_ux),
           host,f)
    copies=[]
    for A,B in pairs:
        a,ax,af=cases[A];b,bx,bf=cases[B]
        need(A[0]!=B[0] and ax==bx and (af^bf)==0x3000 and (af&0x3000) in (0x1000,0x2000),
             'declared reciprocal controls not identical ordered cross-parcel shape with complementary sides')
        for name in ('authored_word','native_meters_truncated','native_positions'):
            need(a[name]==b[name],f'reciprocal result mismatch: {name}')
        need([(j.get('cost16_native'),j.get('exact_score_sha256')) for j in a['stock_cost_modes']]
             ==[(j.get('cost16_native'),j.get('exact_score_sha256')) for j in b['stock_cost_modes']],
             'native local score differs between declared reciprocal physical copies')
        copies.append(dict(keys=[hexkey(A),hexkey(B)],same_native_length_geometry_positions_and_cost=True))
    need(bool(cases),'no author controls selected')
    return dict(schema=FAMILY,scope=scope,baseline_mp0_sha256=before_sha,authored_mp0_sha256=after_sha,
         exact_H26_baseline_verified=before_sha==H26,release='NO_GO',installable=False,drivable=False,
         hardware=False,live_provider=False,native_route=False,native_set_destination=False,
         byte_changes_within_tested_logical_parcels_only_at_LE32_S5_plus_10=True,
         mp0_compatibility_unchanged=True, parcel_count=len(bl), test_control_count=len(cases),
         every_parcel_normalized=(len(checks_by_parcel)==len(bl)),
         native_normalized_all_words_checked=sum(x['normalized_S5_count'] for x in checks_by_parcel.values()),
         normalized_parcels=[checks_by_parcel[p] for p in sorted(checks_by_parcel)],
         native_verified_local_score_combinations=sum(m.get('opt_score_count',0)
             for a,_,_ in cases.values() for m in a['stock_cost_modes']),
         native_verified_local_xy_samples=sum(len(a['native_positions']['xy_samples']) for a,_,_ in cases.values()),
         native_instruction_fingerprints=abi.stock_fingerprints,
         unchanged_projection_leaf_results=[v[0] for k,v in sorted(cases.items())],
         reciprocal_checks=copies)


def cli():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('before','after','modules','reader','shape','vm','root','standard'):
        p.add_argument(name,type=Path)
    p.add_argument('--scope',choices=SCOPE,required=True)
    p.add_argument('--before-sha',required=True)
    p.add_argument('--after-sha',required=True)
    p.add_argument('--edge',action='append',type=key,default=[])
    p.add_argument('--reciprocal',action='append',nargs=2,type=key,default=[])
    a=p.parse_args()
    print(json.dumps(scan(a.before,a.after,a.scope,a.edge,a.reciprocal,a.modules,a.reader,
                          a.shape,a.vm,a.root,a.standard,a.before_sha,a.after_sha),
                     indent=2,sort_keys=True))


if __name__=='__main__':
    cli()

