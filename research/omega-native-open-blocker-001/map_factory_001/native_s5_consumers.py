#!/usr/bin/env python3
"""S5 consumer replay, pinned unchanged routines; no provider/CE/route supplied."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

def need(ok, reason):
    if not ok:
        raise ValueError(reason)

def p32(n):
    return struct.pack('<I', n & 0xffffffff)

def u32(b, p=0):
    return struct.unpack_from('<I', b, p)[0]

def i32(n):
    n &= 0xffffffff
    return n - (1 << 32) if n >= 1 << 31 else n

def div(a, b):
    return (abs(a) // abs(b)) * (-1 if (a < 0) != (b < 0) else 1)

def digest(x):
    return sha256(x).hexdigest()

NAV1 = '87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751'
MEM_NORM = ((0x104d3f8,0x104d40c),(0x104d6f0,0x104dbe4),
            (0xff87cc,0xff87d2),(0x1fcb2a4,0x1fcb436))
DIV_LEAVES = ((0xff8910,0xff8916), (0x1fbf638,0x1fbf6d2))
NORM, GET, SPEED_INIT = (0x104dbe8,0x104de88), (0x101b428,0x101b44e), (0x10165fc,0x1016682)
DIRECT, PACK, ADDR_OFF = (0x104d8a0,0x104d97a), (0xffb97c,0xffbac0), (0xffee0c,0xffee64)
# Post-provider consumer starts after a status branch with actual normalized data, not status.
DECISION, PASS, DENY = (0x101f2e0,0x101f2ea), 0x101f2ec, 0x101f3e6
TABLE = 0x1137260
BASESPEED = 0x10d8a90
META, GEOM, ADDR = 0x14000000, 0x15000000, 0x16000000

def run(bnl, sc, reader, shape, modules, vm, root, standard):
    sys.path.insert(0, str(standard))
    from s5_common import NAV_DATA, disc_member, layout, load_bound_file, sources
    from s5_stock_distance import CORE_CODE, NAV_CODE, VM_PIN, METRIC
    helpers = sources(root,reader,shape)
    load_bound_file(vm,VM_PIN)
    m = runpy.run_path(str(vm))
    NODE,OUT,STACK = (m[k] for k in ('NODE','OUT','STACK'))
    nav = load_bound_file(modules/'NavigationRem.dll'/'section_0.bin',NAV_CODE)
    data = load_bound_file(modules/'NavigationRem.dll'/'section_2.bin',NAV_DATA)
    ro = load_bound_file(modules/'NavigationRem.dll'/'section_1.bin',NAV1)
    core = load_bound_file(modules/'coredll.dll'/'section_0.bin',CORE_CODE)
    # NavigationRem RVA section bases derived from restored ROM records.
    # Section 1 not needed by positive control; all real branches remain bounded.
    extra = ((0x10d7000,data),(0x1fa1000,core))
    class Lab(m['VM']):
        def read(self, address, size):
            for lo, b in extra:
                if lo<=address<=lo+len(b)-size:
                    return b[address-lo:address-lo+size]
            return super().read(address,size)
    def leaf(row, interval, abi, n, *, setup=None, budget=3000, allow=(), stop=None, watch=()):
        v=Lab(nav); v.base=0xfd1000
        trace=[]
        out,_=v.run(row,entry=interval[0],allowed=interval,abi=abi,output_size=n,
            setup=setup,budget=budget,allowed_extra=allow,
            watch=watch,observer=trace.append if watch else None,
            **({} if stop is None else {'stop_at':stop}))
        return out,v,trace

    def init_speed(mode):
        _,v,_=leaf(b'',SPEED_INIT,dict(r4=mode),0,allow=DIV_LEAVES,budget=15000)
        speeds=struct.unpack_from('<16i',data,BASESPEED-0x10d7000+mode*64)
        table=v.read(TABLE,128)
        ref=tuple((s*5280+1800)//3600 for s in speeds)
        b=struct.unpack('<32i',table)
        need(b==ref+tuple(i//2 for i in ref),'native table differs from independent integer formula')
        need(u32(v.read(0x10dd8e0,4))==BASESPEED+mode*64,'native speed-table selector')
        return table,dict(input_speed_table=speeds,divisors=b[:16],biases=b[16:],steps=v.steps,
            actual_runtime_table_sha256=digest(table))
    tables_and_receipts = [init_speed(i) for i in range(4)]
    table=tables_and_receipts[0][0]
    divs, biases = struct.unpack('<16i',table[:64]), struct.unpack('<16i',table[64:])
    need(divs[:11]==(81,51,47,44,22,44,29,22,3,44,3),'unexpected default divisors')
    def normalized_page(page):
        def setup(v):
            v.put(OUT,bytes(0x78));v.put(OUT+0x64,p32(GEOM));v.put(OUT+0x6c,p32(ADDR))
            v.put(GEOM,bytes(300000));v.put(ADDR,bytes(100000));v.put(STACK+0x10,p32(0))
        meta,v,_=leaf(page,NORM,dict(r4=OUT,r5=NODE,r6=NODE,r7=8),0x78,
                       setup=setup,allow=MEM_NORM,budget=18*len(page)+10000)
        need(v.regs()['r0']==0,'native normalization did not succeed')
        at,count,extent=struct.unpack_from('<HHH',page,40)
        n=u32(meta,0x60)
        need(n==count and (not n or v.read(u32(meta,0x5c),extent)==page[at:at+extent]),'S10 normalization')
        sizes=(u32(meta,0x20)*12,u32(meta,0x28)*12,u32(meta,0x30)*10,u32(meta,0x38)*16,extent)
        buf=tuple((u32(meta,f),v.read(u32(meta,f),s)) for f,s in zip((0x1c,0x24,0x2c,0x34,0x5c),sizes) if s)
        return meta,buf,v.steps
    def package(meta,buf,p,e,length,flags):
        def setup(v):
            for a,b in buf: v.put(a,b)
            v.put(META,meta);v.put(STACK+0x10,p32(META));v.put(TABLE,table)
            v.put(OUT,b'\xa5'*0x34+b'\x93'*8)
        out,v,t=leaf(b'',PACK,dict(r8=OUT,r10=(p<<12)|e),0x3c,setup=setup,stop=0xffbac2,
                     allow=(GET,*DIV_LEAVES), budget=10000,
                     watch=((u32(meta,0x34)+16*e+12,u32(meta,0x34)+16*e+16,'normalized_S5_word'),
                            (OUT+8,OUT+16,'projected_length_and_cost')))
        c=(flags>>3)&15
        full=div(i32(length+biases[c]),divs[c])
        narrowed=(full&0xffff) or 1
        need(u32(out,8)==length and struct.unpack_from('<HH',out,12)==(narrowed,narrowed)
             and out[0x34:]==b'\x93'*8,'stock downstream length/cost')
        wanted={('0x0101B434','READ'),('0x00FFBA8A','WRITE'),('0x00FFBAC0','WRITE')}
        need(wanted<={(e['pc'],e['kind']) for e in t},'watch stream did not show sourced length and cost')
        return out[:0x34],dict(road_type_index=c,source_length_word=length,speed_divisor=divs[c],
                   offset_bias=biases[c],cost_before_uint16=full,cost_at_0x0c_and_0x0e=narrowed,
                   steps=v.steps, memory_events=[{k:a[k] for k in ('pc','kind','size','value','provenance')} for a in t])
    def vertices(normed,e,n):
        meta,buf,_=normed
        def setup(v):
            for a,b in buf:v.put(a,b)
            v.put(META,meta);v.put(STACK+0x10,p32(META));v.put(STACK+0x38,p32(OUT))
        out,v,_=leaf(b'',(0x106066a,0x10607de),dict(r9=e,r13=3,r8=n),12*n,
                     setup=setup,stop=0x10607e0,budget=120000)
        need(v.regs()['r0']==n,'native shape count')
        return out,v.steps
    def chord(a_b):
        _,v,_=leaf(a_b,METRIC[0],dict(r4=NODE,r5=NODE+12),0,allow=METRIC[1:])
        return v.regs()['r0']
    def admissibility(record, value):
        ok=value<=u32(record,8)
        _,v,_=leaf(record,DECISION,dict(r9=NODE),0,setup=lambda v:v.put(STACK+0x3c,p32(value)),
                   stop=PASS if ok else DENY)
        need(ok or v.regs()['r0']==0xffffffff,'guard did not return -1 on overshoot')
        return ok
    def native_unit(l):
        # Authored numeric fixture for the bare conversion, not a navigation message emitted by stock.
        # Stage 1 reads LE32 field +8 of the caller buffer, converts to double, multiplies, truncates.
        _,v,_=leaf(bytes(8)+p32(l),(0x107d8e0,0x107d932),dict(r8=NODE),0,stop=0x107d934,
                 allow=((0x10b3d34,0x10b3d3a),(0x1fc2084,0x1fc20a2),(0xff8880,0xff8886),
                        (0x1fc3da8,0x1fc407e)),budget=3000)
        got=u32(v.read(STACK+0x2c,4))
        c=struct.unpack_from('<d',nav,0x107db20-0xfd1000)[0]
        need(c==0.3048 and got==int(l*c),'actual message-unit conversion differs')
        return dict(caller_fixture=l,exact_float_factor=c,result_integer=got,steps=v.steps)

    def stock_score(packed):
        # Provider projection comes from package(), not fabricated; independent native scoring leaf.
        R=(0x1096fe0,0x1097062)
        c=(u32(packed,4)>>3)&15
        k=u32(packed,4)&7
        select=struct.unpack_from('<10I',data,0x10da8b0-0x10d7000)
        fac=struct.unpack_from('<8i',data,0x10da870-0x10d7000)
        scores=[]
        for opt,mask in enumerate(select):
            for side in range(2):
                w=struct.unpack_from('<H',packed,12+2*side)[0]<<4
                s=w if mask&1 else 0
                if mask&2:s+=div(i32(w*divs[c]),divs[0])
                if mask&0x20:s=i32(fac[k]*s)>>4
                expected=(max(16,s)+8)>>4
                _,v,_=leaf(packed,R,dict(r4=NODE,r5=side,r6=opt),0,allow=DIV_LEAVES,
                    setup=lambda v:v.put(TABLE,table))
                need(v.regs()['r0']==expected,'cost score differs from independent evaluator')
                scores.append([opt,side,mask,expected])
        return scores

    def nearest_offset(q,n):
        _,v,_=leaf(b'',ADDR_OFF,dict(r4=q),0,stop=0xffee66,setup=lambda v:v.put(STACK+0x28,p32(n)))
        return v.regs()['r4']
    def actual_case(mp,rows,p,e):
        loc,raw,n=rows[p]
        page=helpers[1](mp[loc:loc+n],raw)[1]
        off,num,end=struct.unpack_from('<HHH',page,20)
        need(end-off==num*14 and 0<=e<num,'stock S5 physical range')
        wire=page[off+14*e:off+14*(e+1)]
        f,_,_,_,word=struct.unpack('<HIHHI',wire)
        _,_,_,length,host,_=list(helpers[-1](page,p,helpers[-2]))[e]
        need(word==length,'length differs from independent reader')
        norm=normalized_page(page)
        meta,buf,t=norm
        packed,info=package(meta,buf,p,e,length,f)
        checks=[(x,admissibility(packed,x)) for x in (0,length-1,length,length+1,0xffffffff)]
        line,ns=vertices(norm,e,len(host))
        actual=tuple(struct.unpack_from('<ii',line,j) for j in range(0,len(line),12))
        need(actual==host,'shape different from independent geometry')
        chords=[chord(line[j:j+24]) for j in range(0,len(line)-12,12)]
        res=dict(parcel=p,edge=e,normalizer_steps=t,stock_shape_steps=ns,vertices=len(host),**info,
                 unsigned_offset_admissibility=checks,native_chord_sum=sum(chords),wire_sha256=digest(wire),
                 downstream_stock_score_controls=stock_score(packed),vertex_tag_sha256=digest(b''.join(line[j+8:j+12] for j in range(0,len(line),12))))
        # Actual consumers' input/outputs, not an assertion this edge owns a real house address.
        # For q=2..6, pass through the genuine decoded length while holding geometry fixed.
        if len(chords)>1 and sum(chords)>0:
            results=[]
            comparable=sum(chords)
            for q in range(2,7):
                r=int(q)
                old=nearest_offset(r,length)
                new=nearest_offset(r,comparable)
                def pos(offset):
                    k0=len(chords)+1
                    def setup(v):
                        v.put(STACK+0x10,p32(1));v.put(STACK+0x3c,p32(offset))
                        v.put(STACK+0x44,p32(OUT+4));v.put(OUT,b'\xa5'*64)
                    out,v,_=leaf(line,(0x101f34a,0x101f3dc),
                        dict(r8=OUT,r9=OUT+8,r10=NODE,r11=k0,r12=k0-1,r13=1),64,
                        setup=setup,stop=0x101f3de,allow=METRIC,budget=k0*1700)
                    j,o=struct.unpack_from('<II',out)
                    need(0<=j<len(chords) and o==sum(chords[:j]) and out[36:60]==line[12*j:12*j+24],
                        'native segmentation differed from independent record order')
                    need(o<=offset and (j==len(chords)-1 or offset<=o+chords[j]),'native chord offset violated oracle')
                    coords,w,_=leaf(out[36:60],(0x101f510,0x101f628),
                        dict(r4=NODE,r5=NODE+12,r6=offset-o,r7=OUT),12,allow=METRIC)
                    need(w.regs()['r0']==0,'unmodified XY leaf failure')
                    return dict(chord=j, prior=o, residual=offset-o, exact_XY_sha256=digest(coords[:10]))
                a=pos(old);b=pos(new)
                results.append(dict(quantized_class=q,offset_from_real_S5=old,
                    stock_shape_hypothesis_offset=new,using_real_S5=a,
                    isolated_chord_sum_alternative=b,position_changed=a['exact_XY_sha256']!=b['exact_XY_sha256']))
            res['isolated_quantized_position_compare']=results
        return res

    reports={}
    for name, iso, cases in (('BNL',bnl,[(0,115),(3409,1),(3931,2)]),('SC',sc,[(4745,4),(9324,2),(11214,100)])):
        mp=disc_member(iso,name,helpers);rows=layout(mp,helpers)
        reports[name]=[actual_case(mp,rows,p,e) for p,e in cases]
    synth=[]
    # Only the bytes of an authored test row, never replace an OEM/provider record.
    for n in (0,1,2,65535,65536,196606,196607,196608,0x7fffffff,0x80000000,0xffffffff):
        flags=8<<3 # nonzero divisor and tiny first quotient makes u16 boundary observable
        wire=struct.pack('<HIHHI',flags,0,0,1,n)
        norm,v,_=leaf(wire,DIRECT,dict(r4=OUT,r5=1,r6=NODE),16)
        need(u32(norm,12)==n,'raw carriage is 32 bit')
        meta=bytearray(0x78)
        for i,val in [(0x1c,NODE+64),(0x20,2),(0x34,GEOM),(0x38,1)]:meta[i:i+4]=p32(val)
        bufs=((GEOM,norm),(NODE+64,struct.pack('<iii',440000,5200000,0)+struct.pack('<iii',440001,5200000,0)))
        rec=dict(authored_length=n,normalized_length=u32(norm,12),expected_signed_positive=0<n<1<<31)
        if rec['expected_signed_positive']:
            out,ex=package(meta,bufs,0,0,n,flags)
            rec.update(ex)
        else:
            def setup(v):
                v.put(META,meta);v.put(GEOM,norm)
            _,g,_=leaf(b'',GET,dict(r4=META,r5=0,r6=OUT),0,setup=setup,stop=0x100a868)
            need(g.regs()['r5']==0x1b3,'expected assertion dispatch')
            rec['diagnostic_dispatch_before_external_logging']='0x0100A868'
            rec['graceful_rejection_proved']=False
        synth.append(rec)
    units=[native_unit(l) for l in (0,1,100,1000,5280,12500,196607,446027)]
    tagged=[]
    for t1,t2 in ((0,0), (0x00000011,0x0043008b),(0x87ff80aa,0x7f24de65),(0xffffffff,0x00001505)):
        pair=struct.pack('<iiIiiI',480000,5210000,t1,480200,5210100,t2)
        w=chord(pair)
        out,v,_=leaf(pair,(0x101f510,0x101f628),dict(r4=NODE,r5=NODE+12,r6=w//2,r7=OUT),
                     12,allow=METRIC)
        need(struct.unpack_from('<H',out,8)[0]==t1&0xffff,'last word semantics')
        tagged.append(dict(input_tags=(t1,t2),stock_chord=w,XY_sha256=digest(out[:8]),copied_low16=t1&0xffff))
    need(len({(a['XY_sha256'],a['stock_chord']) for a in tagged})==1,'unexpected effect of tags on scalar/X/Y')
    return dict(schema='omega_map_factory_001_native_s5_consumer_v1', scope='unmodified isolated Siemens routines on pinned real records and separately labelled authorship controls',
        live_provider=False, native_route=False, OEM_writer_confirmed=False, road_graph_written=False,
        stock_unit_evidence=dict(feet_to_metres_numeric_fixture=units,speed_conversion='divide_trunc(speed*5280+1800,3600)', table_initializer='0x010165FC',
          signed_positive_guard='0x0101B436',address_guard='unsigned offset <= S5 length',
          native_speed_rows=[s for _,s in tables_and_receipts]),
        inputs=dict(nav_text_sha256=digest(nav), nav_rdata_sha256=digest(ro), nav_iat_sha256=digest(data),
          coredll_text_sha256=digest(core)),originals=reports,synthetic_width_controls=synth,synthetic_vertex_tag_controls=tagged)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('bnl','sc','reader','shape','modules','vm','root','standard'):
        p.add_argument(name,type=Path)
    print(json.dumps(run(**vars(p.parse_args())),indent=2,sort_keys=True))
