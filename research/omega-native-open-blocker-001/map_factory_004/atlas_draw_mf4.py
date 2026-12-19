"""Read-only bounded stock Atlas road-stroke witnesses, never a rendered frame."""
from argparse import ArgumentParser
from hashlib import sha256, file_digest
import json
from pathlib import Path
from struct import iter_unpack, pack, unpack_from
import sys
from zipfile import ZipFile

BASE = '6c00268ea6423cbab9f8a1bbf7aee814f4fbdb47'
MF2_ZIP = '65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039'
MF2_MP0 = '2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f'
MF2_RD = '21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108'
BNL_MP0 = '5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a'
BNL_ISO = '0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd'
ROM_PINS = (
    ('NavigationRem.dll', 0, 0xfd1000, 929724, '91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9'),
    ('NavigationRem.dll', 1, 0x10b4000, 140842, '87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751'),
    ('NavigationRem.dll', 2, 0x10d7000, 497977, 'f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3'),
    ('coredll.dll', 0, 0x1fa1000, None, '9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f'),
    ('coredll.dll', 1, 0x1fe1000, 420, '9402bb655bc3b7331a00f1219ef647565bbe517c74aa0e41026885785867d1cd'),
)

def need(v, m):
    if not v:
        raise ValueError(m)

def sha(b):
    return sha256(b).hexdigest()

def capture(modules, line, anchor, center=(240,104), style=(0,0)):
    # All objects supplied by this caller are explicit numerical viewport and
    # plain vertex/length buffers (the same ABI as MF001 H15); no I/O result,
    # CE context, surface/vtable, or runtime graphics state is created here.
    blocks=[]
    for module, section, address, extent, pin in ROM_PINS:
        b=(modules/module/f'section_{section}.bin').read_bytes()
        need(sha(b)==pin,'wrong stock graphics source')
        blocks.append((address,b.ljust(extent or len(b),b'\0')))
    from s4_field_291 import VM, STACK, NODE
    class Probe(VM):
        def read(self, a, n):
            for lo, raw in blocks:
                if lo <= a <= lo+len(raw)-n:
                    b=bytes(self.mem.get(x,raw[x-lo]) for x in range(a,a+n))
                    self.reads.append(dict(addr=a,size=n,value=int.from_bytes(b,'little')))
                    return b
            return super().read(a,n)
    v=Probe(blocks[0][1]);v.base=blocks[0][0]
    n=len(line)//12
    need(len(line)%12==0 and 2<=n<=32,'bad carrier count')
    V=0x16000000
    D,R,W,L,G=(V+256*i for i in range(1,6))
    def setup(cpu):
        cpu.put(STACK-0x1800,bytes(0x1800))
        cpu.put(STACK+0x10,pack('<4I',L,*style,0))
        state=bytearray(64)
        state[0x20:0x28]=pack('<II',W,D)
        state[0x3c:]=pack('<I',R)
        cpu.put(V,state);cpu.put(D,pack('<4i',400,400,*anchor))
        cpu.put(R,pack('<6i',0,0,32768,0,*center));cpu.put(W,pack('<4i',center[1],center[0],209,480))
        cpu.put(L,bytes(4));cpu.put(G,bytes(16))
    traces=[]
    handoff={}
    def observer(e):
        if e['pc']=='0x010780D0' and not handoff:
            r=e['registers_after']
            handoff.update(count=r['r5'],styles=[r['r6'],r['r7']],
                           argument_bytes=v.read(r['r4'],8*r['r5']))
        if e['kind']=='READ' and e['addr'] in (0x10d8e0c,0x10d8e18):
            traces.append((e['pc'],hex(e['addr']),e['value']))
    stop=None
    try:
        v.run(line,entry=0x104ab5c,abi={'r4':V,'r5':NODE,'r6':n,'r7':G},
              allowed=(0xfd1000,0x10b3fff),allowed_extra=((0x1fa1000,0x1fe0fff),),
              setup=setup,watch=((STACK-0x1800,STACK+0x40,'stack'),
              (0x10d8e0c,0x10d8e1c,'stock globals')),observer=observer,budget=14000)
    except ValueError as exc:
        stop=str(exc)
        need(stop=='unmapped operand 00000000/4 at 0104a526','unexpected native cut: '+stop)
    return handoff,v,stop,traces

def parse_points(buf):
    return tuple(x[:2] for x in iter_unpack('<iiI',buf))

def run(repo, modules, bnl, mf002_zip):
    stages=repo/'research/omega-native-open-blocker-001'
    for rel,pin in (
       ('one_road/s4_field_291.py','9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'),
       ('map_factory_002/native_author_metric.py','810695711feb098aaaab3777902b2d27136c5b6a8837dfc1267ae6a40f17d21f'),
       ('map_factory_002/h26_metric_readback.py','af03b278333fe65f4ec8d5b293e950205f21cbde8036b2dede922ce299d9a80d'),
       ('map_factory_001/s5_common.py','5f91f1852e1cf702f8b2ce3e6cba3a9d6f75c76c280ef1b82844f6b0b201682e'),
       ('map_factory_001/s5_stock_distance.py','b3aad2d9b7870bc2b6e6a6545bd184a80d25ef6f8e6b26dc54ac9b99ca7809a4'),
       ('map_factory_001/native_s5_consumers.py','15e0722365b6783561efdda699fa3ba565c5e7e9523c82b1f06150394997ba66'),
       ('genesis_001/physical_witness.py','63174e10b182ef332abff5437722f5fb9e59f57ba7fdbe06171da08130abe3c5'),
    ):
        need(sha((stages/rel).read_bytes())==pin,'wrong pinned helper: '+rel)
    import pypcode
    need(pypcode.__version__=='3.3.3','wrong PyPcode replay version')
    for d in ('one_road','genesis_001','map_factory_001','map_factory_002'):
        sys.path.insert(0,str(stages/d))
    from native_author_metric import Native, EDGE
    from s5_common import sources, layout, disc_member
    from physical_witness import decode_parcel
    from h26_metric_readback import parse_mp0
    with mf002_zip.open('rb') as f:
        need(file_digest(f,'sha256').hexdigest()==MF2_ZIP,'wrong archived input')
        with ZipFile(f) as z:
            root='H26-METRIC.NON_DRIVABLE/disabled/'
            mf2=z.read(root+'H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab')
            rd=z.read(root+'DUAL.NON_DRIVABLE.rdlogical')
    need(sha(mf2)==MF2_MP0 and sha(rd)==MF2_RD,'wrong map members')
    helpers=sources(stages,repo/'research/NCDR-224-Dnipro-Native-S0/tools/NCDR224_INDEPENDENT_VERIFIER.py',
                    stages/'genesis_003/map_factory_length.py')
    orig=disc_member(bnl,'BNL',helpers)
    need(sha(orig)==BNL_MP0,'wrong MP0 from original disc')
    # H24's independently verified original curved edge; tested as a road,
    # never substituting the author FEA's type-20 symbol.
    ctl_at=5527,18
    a=layout(orig,helpers)
    a2=layout(mf2,helpers)
    graph=parse_mp0(mf2,2976)
    native=Native(modules,stages/'one_road/s4_field_291.py',stages/'map_factory_001')
    result={}
    for name,mp,rows,pn,index,city_rid in (
        ('BeNeLux_original_curved_S10',orig,a,*ctl_at,None),
        ('Kharkiv_Kosmichna_MF002',mf2,a2,80,24,(0,1106)),
        ('Pisochyn_MF002',mf2,a2,64,0x417,(1,2877)),
    ):
        off,size,stored=rows[pn]
        body=mp[off:off+stored]
        codec,plain=decode_parcel(body,size)
        w0,wn,we=unpack_from('<HHH',plain,20)
        need(0<=index<wn and we-w0==EDGE.size*wn and we<=len(plain),'wrong edge directory')
        wire=plain[w0+EDGE.size*index:w0+EDGE.size*(index+1)]
        flags,opaque,u,v,wlen=EDGE.unpack(wire)
        if city_rid is None:
            host=next(x for x in helpers[6](plain,pn,helpers[5]) if x[0]==index)
            need(host[:4]==(index,flags,opaque,wlen) and len(host[4])>2,'wrong curved positive')
            want=host[4]
        else:
            p=graph.parcels[pn]; rid=p.names.get(index)
            need(rid==city_rid[1] and unpack_from('<I',rd,94+60*rid)[0]==city_rid[0],
                 'mismatched city/RD/physical key')
            want=tuple((p.foreign if ext else p.positions)[i] for ext,i in p.edges[index].ends)
            need(not(flags&0x8000) and len(want)==2,'wrong straight control')
        want=tuple(want)
        norm=native.norm(plain)
        line,steps=native.stock_vertices(norm,index,len(want))
        need(parse_points(line)==want and len(set(want))>=2,'native geometry differs from separate host reader')
        anchor=tuple((min(x)+max(x))//2 for x in zip(*want))
        out,v,stop,traces=capture(modules,line,anchor)
        need(out.get('count')==len(want) and stop and traces,
             'missing native projection/graphic boundary')
        screen=tuple(iter_unpack('<ii',out['argument_bytes']))
        def trunc(v, d): return abs(v)//d*(1 if v>=0 else -1)
        analytical = tuple((240+trunc((x-anchor[0])*480,400),
                             209-104-trunc((y-anchor[1])*209,400)) for x,y in want)
        need(screen == analytical and len(set(screen))>=2 and
             all(0<=x<480 and 0<=y<209 for x,y in screen),'independent numeric viewport differs')
        shifted,_,st,_=capture(modules,line,anchor,center=(221,116))
        need(st==stop and tuple(iter_unpack('<ii',shifted['argument_bytes']))==
             tuple((x-19,y-12) for x,y in screen),'viewport translation did not propagate')
        inverse=b''.join(line[x:x+12] for x in range(len(line)-12,-1,-12))
        r,rv,rs,rt=capture(modules,inverse,anchor)
        need(rs==stop and out['styles']==r['styles'] and
             screen==tuple(reversed(tuple(iter_unpack('<ii',r['argument_bytes'])))),
             'stock replay reversal did not reverse screen order')
        result[name]=dict(
            source_mp0_sha256=sha(mp),parcel=pn,local_edge=index,
            rd_city_and_ordinal=city_rid,parcel_codec=codec,parcel_sha256=sha(plain),
            source_geometry_sha256=sha(line),vertex_count=len(want),
            native_normalize_steps=norm[3],native_shape_steps=steps,
            reached_polyline_argument_at='0x10780d0',native_polyline_argument_sha256=sha(out['argument_bytes']),
            observed_style_words=out['styles'],reversed_control_match=True,
            translated_control_match=True,independent_integer_screen_oracle=True,
            stock_graphics_stop=stop,steps=v.steps,stock_global_reads=traces,
            stock_virtual_draw_dispatched=False, frame=False)
    return dict(schema='mf004-stock-atlas-stroke-v1',base_commit=BASE,release='NO_GO',
         input_pins=dict(mf002_archive_sha256=MF2_ZIP,original_benelux_iso_sha256=BNL_ISO,authored_rd_sha256=MF2_RD),
         laboratory_viewport=dict(window_width=480,window_height=209,display_axis_width_wire=400,
          display_axis_height_wire=400,origin_xy=[240,104],shifted_origin_xy=[221,116],
          rotation_cos_s15=32768,rotation_sin_s15=0,origin_geo='midpoint of the original wire shape bounding box'),
         data_acquisition='host ISO/ZIP/parcel reads, no live provider',
         draw_scope='stock normalization and shape leaves then fresh stock Atlas projection with numeric laboratory viewport',
         cases=result,live_ce=False,framebuffer_observed=False,live_graphics_surface=False,systems_substituted=False)

if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    for k in ('repo','modules','bnl','mf002_zip'):
        p.add_argument(k,type=Path)
    print(json.dumps(run(**vars(p.parse_args())),sort_keys=True,indent=2))
