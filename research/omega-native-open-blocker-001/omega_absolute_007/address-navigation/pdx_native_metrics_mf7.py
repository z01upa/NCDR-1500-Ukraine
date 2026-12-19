
"""Execute stock PDX distance, bearing and POI argument handoff on detached inputs."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from importlib.util import spec_from_file_location,module_from_spec
from itertools import islice
import json
from math import acos,atan,cos,sin,pi
from pathlib import Path
import platform
from struct import pack,unpack_from
import sys

from pdx_road_reference_mf7 import BASE,TREE,OLD,PREV,CODES,frozen,need,hx

VM='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'
ROM_MANIFEST='f5c767c6535fe25d06a06ef657e2bdc1a4b77c848e665514f1a81eac04d95120'
NAV=0x11b1000
NR=0xfd1000
DISTANCE=0x11bcad0
ANGLE=0x11bc734
SPHERE=0x11bc8c4
METERS_RADIUS=6371000.0
E5_PER_RAD_LITERAL=5729577.0
DEGREES_PER_RAD_LITERAL=57.29578
PINS={'sin':(1058,0x1fc732c),'cos':(1004,0x1fc75e0),'acos':(989,0x1fc59fc),
      'atan':(991,0x1fc6224),'_addd':(2007,0x1fbd98c),'_divd':(2003,0x1fbf250),'_muld':(2023,0x1fc3da8)}
MAX_U32=2**32-1
SYNTHETIC=(
    ((0,0),(0,0)),
    ((0,0),(100,0)), ((0,0),(0,100)), ((0,0),(-100,0)), ((0,0),(0,-100)),
    ((0,0),(101,71)), ((0,0),(101,-71)), ((0,0),(-101,71)), ((0,0),(-101,-71)),
    ((0,4900000),(100,0+4900000)), ((0,6000000),(100,6000000)),
    ((0,4900000),(100,100+4900000)), ((0,-4900000),(100,-4900100)),
    ((0,8900000),(100,8900300)), ((0,-8900000),(-30,-8900400)),
)
KNOWN_DELTA=((-114,202),(909,2701),(-1071,-4033),(22013,-5128))


def planar_bearing(origin, point):
    dx,dy=point[0]-origin[0],point[1]-origin[1]
    if dx==0:
        return 90 if dy>=0 else 270
    signed=atan(dy/dx)
    if dx<0:
        signed+=pi
    return int(signed*DEGREES_PER_RAD_LITERAL)%360


def sphere_distance(origin, point):
    """Independent spherical law of cosines using literal embedded units."""
    a=origin[1]/E5_PER_RAD_LITERAL
    b=point[1]/E5_PER_RAD_LITERAL
    delta=(point[0]-origin[0])/E5_PER_RAD_LITERAL
    prod=sin(a)*sin(b)+cos(a)*cos(b)*cos(delta)
    return int(acos(max(-1.0,min(1.0,prod)))*METERS_RADIUS)


def inventory(repo,decoded,modules):
    h=repo/OLD/'rom_dependency_inventory.py'
    need(hx(h.read_bytes())==ROM_MANIFEST,'wrong frozen O32 verification helper')
    spec=spec_from_file_location('mf007_frozen_inventory',h)
    m=module_from_spec(spec);sys.modules[spec.name]=m;spec.loader.exec_module(m)
    return m.modules_for(decoded,modules)


class Native:
    def __init__(self,repo,decoded,modules):
        v=repo/TREE/'one_road/s4_field_291.py'
        need(hx(v.read_bytes())==VM,'wrong frozen VM revision')
        spec=spec_from_file_location('mf007_frozen_vm',v)
        m=module_from_spec(spec);spec.loader.exec_module(m)
        self.m=m;self.sections={};self.last_math_exists=False
        mods,self.rom=inventory(repo,decoded,modules)
        for name in ('NaviDB.dll','coredll.dll','NavigationRem.dll'):
            a=mods[name.lower()]
            for sec in a.sections:
                self.sections[a.linkbase+sec.rva] = (a,sec)
        core=mods['coredll.dll']
        self.math={}
        for n,(ord_,adr) in PINS.items():
            need(core.symbols[n]==ord_ and core.exports[ord_]['link_va']==adr and
                 ('coredll.dll',None,ord_,adr) in mods['navidb.dll'].imports,
                 'stock compiler ABI/import/export signature changed')
            self.math[adr]=n
        zero=core.sec(0x41058,4,stored=False)
        need((zero.index,zero.rva,len(zero.data),zero.size)==(1,0x41000,8,0x1a4),
             'the documented O32 zero-tail scope no longer matches')
        stage=self
        class V(m.VM):
            def read(self,a,n):
                if a==self.pc and n==2:
                    if a in stage.math: self.witness_math.append(stage.math[a])
                    if a in (DISTANCE,SPHERE,ANGLE): self.witness_region.add(a)
                for b,ent in stage.sections.items():
                    mod,local=ent
                    if b<=a<=b+local.size-n:
                        if a>=b+len(local.data):
                            if a!=self.pc:
                                self.virtual_trace.append((a,n))
                        # Immutable Module.read, exact O32 extent plus the
                        # documented zero-filled tail, never a service result.
                        return mod.read(a-mod.linkbase,n)
                return super().read(a,n)
        self.vm=V(b'')
        self.allowed=tuple((base,base+len(s.data)-2) for base,(a,s) in self.sections.items()
                           if base in (NAV,0x1fa1000))
        need(len(self.allowed)==2,'expected two executable sections')
        ndb=mods['navidb.dll']
        d=lambda a:unpack_from('<d',ndb.read(a-ndb.linkbase,8))[0]
        need((d(0x11bcaa4),d(0x11bcaac),d(0x11bc8b4),d(0x11bc8bc))==
             (METERS_RADIUS,E5_PER_RAD_LITERAL,DEGREES_PER_RAD_LITERAL,pi),
             'spherical/bearing constants differ')

    def reset_observation(self):
        self.vm.witness_math=[]
        self.vm.witness_region=set()
        self.vm.virtual_trace=[]

    def execute(self,origin,point):
        m=self.m;v=self.vm;self.reset_observation()
        def setup(q):
            q.put(m.STACK+0x10,pack('<II',m.OUT,m.OUT+4))
            q.put(m.OUT,b'\xd6'*12)
        out,_=v.run(b'',entry=DISTANCE,abi=dict(zip(('r4','r5','r6','r7'),origin+point,strict=True)),
                    allowed=self.allowed[0],allowed_extra=self.allowed[1:],setup=setup,
                    budget=80000,output_size=12)
        need(out[8:]==b'\xd6'*4 and v.regs()['r0']==0 and v.witness_region=={DISTANCE,SPHERE,ANGLE},
             'both genuine math methods did not complete')
        need(all(a==0x1fe1058 and n==4 for a,n in v.virtual_trace),
             'unmodelled native state reached beyond the documented O32 numeric data tail')
        actual=unpack_from('<2i',out)
        expect=sphere_distance(origin,point),planar_bearing(origin,point)
        need(actual==expect,'stock spherical distance or bearing differs from independent model')
        d,br=actual
        return d,br,v.steps,tuple(sorted(set(v.witness_math))),len(v.virtual_trace)

    def caveat(self):
        """Read-only negative: actual routine reaches unavailable static extent if mis-mapped."""
        m=self.m;v=self.vm;self.reset_observation()
        b=0x1fe1000
        mod,sec=self.sections.pop(b)
        def setup(q):
            q.put(m.STACK+0x10,pack('<II',m.OUT,m.OUT+4));q.put(m.OUT,b'\xd6'*12)
        try:
            v.run(b'',entry=DISTANCE,abi={'r4':0,'r5':4900000,'r6':100,'r7':4900000},
                  allowed=self.allowed[0],allowed_extra=self.allowed[1:],setup=setup,
                  budget=80000,output_size=12)
        except ValueError as e:
            need('01fe1058/4 at 01fc0dd0' in str(e),'wrong missing-section boundary')
            need(v.read(m.OUT,12)==b'\xd6'*12,'outputs changed before mathematical completion')
            return {'missing_at':'0x01fe1058','actual_pc':'0x01fc0dd0','steps':v.steps,
                    'no_result_written':True}
        finally:
            self.sections[b]=(mod,sec)
        raise ValueError('missing required O32 extent was not detected')

    def project_tail(self,wire):
        v=self.vm;m=self.m;self.reset_observation()
        guard=b'\x52'*0xc4
        expected=unpack_from('>5I',wire,len(wire)-20)
        before=wire[-20:]
        def set_tail(q):
            q.put(m.NODE+4,before)
            q.put(m.OUT,guard)
        out,_=v.run(b'',entry=0x11bc6ae,stop_at=0x11bc6f0,setup=set_tail,
                    abi={'r14':m.NODE,'r8':m.OUT},allowed=(0x11bc6ae,0x11bc6ee),
                    allowed_extra=((0x11ba318,0x11ba33c),),budget=300,output_size=len(guard))
        need(out==guard[:0xa4]+pack('<5I',*expected)+guard[0xb8:],'five word PDX consumption')
        return out,v.steps

    def handoff(self,navi_record,which):
        """Use actual stock POI consumer from after the unexecuted COM GetPOI."""
        v=self.vm;m=self.m;self.reset_observation()
        start,stop=(0xff1c36,0xff1c62) if which=='pick' else (0xff0062,0xff008e)
        need(which in ('pick','certify'),'unknown stock POI caller')
        # Caller-owned inactive numeric location state; no ready provider,
        # COM object, destination, query result or CE state is supplied.
        def setup(v):
            v.put(m.NODE,navi_record)
            v.put(m.STACK+0x20,pack('<I',m.NODE))
            v.put(m.ARGS+0x770,b'\x7b'*0xa4)
            v.put(m.ARGS+0x78c,pack('<I',1))
        trace=[]
        v.run(b'',entry=start,stop_at=stop,allowed=(start,stop-2),
              allowed_extra=((0xff4a94,0xff4ac4),(0xff4ae0,0xff4b14)),
              abi={'r9':m.ARGS},setup=setup,budget=200,output_size=0,
              watch=((m.NODE+0xa4,m.NODE+0xb8,'real original projected PDX fields'),
                     (m.ARGS+0x770,m.ARGS+0x814,'detached location numeric ABI')),
              observer=trace.append)
        got_ref=unpack_from('<3I',v.read(m.ARGS+0x790,12))
        got_xy=unpack_from('<3I',v.read(m.ARGS+0x7f0,12))
        seen=[x['addr']-m.NODE for x in trace if x['kind']=='READ' and x['addr']>=m.NODE+0xa4 and
              x['addr']<m.NODE+0xb8]
        need(got_ref==unpack_from('<3I',navi_record,0xac) and
             got_xy==(*unpack_from('<2I',navi_record,0xa4),0)
             and seen==[0xac,0xb0,0xb4,0xa4,0xa8],
             'distinct stock graph/XY slot writes were not observed')
        return got_ref,got_xy,v.steps


def experiment(repo,decoded,modules,media):
    o=frozen(repo,OLD/'pdx_primary_mf5.py')
    prev=frozen(repo,PREV/'pdx_secondary_mf6.py')
    n=Native(repo,decoded,modules)
    fixtures=[];native_math=set()
    for origin,point in SYNTHETIC:
        d,a,steps, math, zeros=n.execute(origin,point)
        native_math.update(math)
        fixtures.append({'origin_lat_e5_synthetic':origin[1],
                         'integer_delta_synthetic':[point[i]-origin[i] for i in range(2)],
                         'distance':d,'bearing':a,'steps':steps,'zero_tail_reads':zeros})
    originals={}
    sums=Counter()
    for i in CODES:
        data,_,source=o.original_inputs(repo,i,media/f'CD_{i}.iso')
        stream=sha256();ct=Counter();rows=[];mb=set()
        for j,c in enumerate(islice(prev.original_categories(data),2)):
            if not c.secondary:
                continue
            pairs=(c.secondary[0][1][0],c.secondary[-1][1][-1])
            rows.extend(pairs)
        need(len(rows)==4,'original control category missing')
        for j,r in enumerate(rows):
            p,steps=n.project_tail(r.wire)
            ct['real_original_row_tail_projections']+=1
            ct['row_tail_steps']+=steps
            for mode in ('pick','certify'):
                ref,xy,steps=n.handoff(p,mode)
                ct[f'native_{mode}_handoff']+=1
                ct[f'native_{mode}_steps']+=steps
                stream.update(pack('<5I',*ref,*xy[:2]))
            # An explicit ordinary query near a true stock POI, no fake
            # filesystem response and no claim this query happened on-car.
            point=(r.x,r.y)
            origin=tuple(p-k for p,k in zip(point,KNOWN_DELTA[j],strict=True))
            d,a,steps,math,zero=n.execute(origin,point)
            ct['native_squared_sphere_no_substitution']+=1
            ct['distance_bearing_steps']+=steps
            ct['documented_zero_data_reads']+=zero
            stream.update(pack('<2i',d,a)); mb.update(math)
        sums.update(ct)
        native_math.update(mb)
        originals[i]=dict(source=source,counts=dict(ct),actual_math_exports=sorted(mb),
                          ordered_projections_sha256=stream.hexdigest())
    need(native_math==set(PINS),'not all verified genuine math thunks were actually executed')
    return {'schema':'mf007-native-pdx-metrics-and-lc-handoff-v1','base_commit':BASE,
            'release':'NO_GO','originals':originals,'totals':dict(sums),'synthetic':fixtures,
            'negative_without_o32_tail':n.caveat(),'rom':n.rom,
            'actual_navidb_coredll_imports':{n:[o,hex(a)] for n,(o,a) in PINS.items()},
            'graph_field_projection':{'wire_trailer_offsets':[8,12,16],'post_read_offset':0xac,
                 'location_slot0_offset_relative_to_inactive_subcontext':0x790,
                 'separate_xy_offset':0x7f0},
            'sphere_constants':[METERS_RADIUS,E5_PER_RAD_LITERAL,DEGREES_PER_RAD_LITERAL],
            'bearing_unit':'planar raw-coordinate degrees, east=0, positive north, not a vehicle heading',
            'license_or_authentication_researched':False,'native_file_read':False,
            'real_provider':False,'stock_route':False,'author_pdx_installed':False,
            'math_section_filled_by_documented_o32_virtual_layout':True,'system_results_substituted':False,
            'scope':'genuine numeric callees, selected/certified PDX copying after COM boundary only'}


if __name__=='__main__':
    import pypcode
    need(pypcode.__version__=='3.3.3' and platform.python_version_tuple()[:2]==('3','12'),
         'use pinned PyPcode 3.3.3 and Python 3.12')
    a=ArgumentParser(description=__doc__)
    for n in ('repo','decoded','modules','media'):a.add_argument(n,type=Path)
    print(json.dumps(experiment(**vars(a.parse_args())),sort_keys=True,indent=2))

