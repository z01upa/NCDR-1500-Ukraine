
"""Bound first PDX trailer word to a physical S5 in a specifically pinned MP0.

The first trailer field's on-disc semantics are exercised against exact
originals; offline spelling of a key is not a provider-ready POI. Remaining
PDX fields, destination authorization, and graph placement are not inferred.
"""
from __future__ import annotations

from argparse import ArgumentParser
from collections import Counter,defaultdict
from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256,file_digest
from importlib.util import spec_from_file_location,module_from_spec
import json
from pathlib import Path
from struct import Struct,pack,unpack_from
import sys
from zipfile import ZipFile

BASE='2875b66de35029b05fa3d7714e6a9797087bbc90'
TREE=Path('research/omega-native-open-blocker-001')
OLD=TREE/'omega_absolute_005'
PREV=TREE/'omega_absolute_006'
DESCRIPTOR=Struct('<4iIHH')
S5=Struct('<HIHHI')
CODES=('7178','7182','7183','7184','7185','7186','7187','7188')
MASK=0xfff
MAX_P=0xffff

PINS={
    OLD/'pdx_primary_mf5.py':'d3f6f36e4c8fa626ba68b26645adc8295723ef02ad304f06a69284477288a127',
    PREV/'pdx_secondary_mf6.py':'90993441f2badebdc5fd234739962b907b4458c212502cf67234818b10dccb94',
    TREE/'genesis_001/physical_witness.py':'63174e10b182ef332abff5437722f5fb9e59f57ba7fdbe06171da08130abe3c5',
    TREE/'genesis_003/map_factory_length.py':'3a0bf3f626544096d1a2f0d68ce9bf362e8084828eca9f345e15e622e3286f8a',
    Path('research/NCDR-224-Dnipro-Native-S0/tools/NCDR224_INDEPENDENT_VERIFIER.py'):'773f658ae1a67368eee1cd91fae72dbc94fc57496b9d5e9623b0e13bfdbce90c',
}
H26_ZIP='65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039'
H26_XW='463a8f2d7713c3dcc02d99b97ab08c22c78786b79e3f979029498ded5556cee7'
SOURCE='a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741'
MF002='2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f'
MF006='d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13'
PROTO='MF007_DETACHED_PDX_PHYSICAL_REF_ONLY'


def need(t,msg):
    if not t:
        raise ValueError(msg)


def hx(b):
    return sha256(b).hexdigest()


def strict_json(data):
    def unique(pairs):
        d=dict(pairs)
        need(len(d)==len(pairs),'duplicate JSON fields')
        return d
    return json.loads(data,object_pairs_hook=unique)


def frozen(repo,file):
    path=repo/file
    need(hx(path.read_bytes())==PINS[file],'frozen helper revision differs')
    name='mf007_frozen_'+path.stem
    spec=spec_from_file_location(name,path)
    m=module_from_spec(spec)
    sys.modules[name]=m
    spec.loader.exec_module(m)
    return m


def s5helpers(repo):
    raw=frozen(repo,TREE/'genesis_001/physical_witness.py')
    shape=frozen(repo,TREE/'genesis_003/map_factory_length.py')
    coordinates=frozen(repo,Path('research/NCDR-224-Dnipro-Native-S0/tools/NCDR224_INDEPENDENT_VERIFIER.py'))
    return raw.decode_parcel, lambda b,p:shape.sub(b,p,coordinates.s0)


@dataclass(frozen=True)
class EdgeKey:
    parcel: int
    edge: int
    def __post_init__(self):
        need(type(self.parcel) is int and type(self.edge) is int and
             0<=self.parcel<MAX_P and 0<=self.edge<=MASK,'invalid physical parcel or S5 ordinal')

    @property
    def word(self):
        return (self.parcel<<12)|self.edge

    @property
    def wire(self):
        return self.word.to_bytes(4,'big')

    @classmethod
    def from_word(cls,w):
        need(type(w) is int and 0<=w<=(MAX_P<<12)-1,'word outside supported MP0 key space')
        return cls(w>>12,w&MASK)


def tail_key(wire):
    need(type(wire) is bytes and len(wire)>=32,'not a full wire PDX row buffer')
    return unpack_from('>I',wire,len(wire)-12)[0]


class Graph:
    def __init__(self, raw, expected_sha256, helpers):
        need(114<=len(raw)<=512*2**20 and
             raw[:13]==b'(*$SIEMENS&^)' and hx(raw)==expected_sha256,'unmatched MP0 physical SHA/layout')
        n,=unpack_from('<I',raw,86)
        n2,=unpack_from('<H',raw,112)
        need(0<n==n2<=MAX_P and 114+DESCRIPTOR.size*n<=len(raw),'MP0 count/extent')
        self.boxes=[]
        self.refs=[]
        self.raw=raw
        self.sha256=expected_sha256
        self.inflate,self.geometries=helpers
        for i,v in enumerate(DESCRIPTOR.iter_unpack(memoryview(raw)[114:114+DESCRIPTOR.size*n])):
            x,y,xx,yy,at,length,stored=v
            need(x<=xx and y<=yy and 114+DESCRIPTOR.size*n<=at<at+stored<=len(raw)
                 and 46<=length<=65535 and stored>0,'bad parcel descriptor')
            self.boxes.append((x,y,xx,yy))
            self.refs.append((at,length,stored))

    def page(self, p):
        need(0<=p<len(self.refs),'unknown MP0 parcel')
        at,n,stored=self.refs[p]
        return self.inflate(self.raw[at:at+stored],n)[1]

    def sub(self,p):
        b=self.page(p)
        s,count,end=unpack_from('<3H',b,20)
        need(46<=s<=end<=len(b) and end-s==S5.size*count,'invalid physical S5 extent')
        return b,s,count

    def checked_edge(self,k,*,with_shape=True):
        b,p,n=self.sub(k.parcel)
        need(k.edge<n,'unknown physical S5 ordinal')
        row=b[p+S5.size*k.edge:p+S5.size*(k.edge+1)]
        if not with_shape:
            return row,()
        shapes=tuple(self.geometries(b,k.parcel))
        need(len(shapes)==n and shapes[k.edge][0]==k.edge,'independent reader did not map typed S5')
        return row,shapes[k.edge][-2]


def shape_digest(path):
    return hx(b''.join(pack('<ii',*xy) for xy in path))


def bounded_fragment(graph, claim):
    """After exact manual source review, emit the 4-byte slot, not a PDX row."""
    need(type(claim) is dict and set(claim)=={
         'graph_sha256','parcel','s5','s5_wire_sha256','shape_sha256'},'need complete edge proof')
    need(claim['graph_sha256']==graph.sha256,'wrong MP0 revision for edge proof')
    k=EdgeKey(claim['parcel'],claim['s5'])
    row,path=graph.checked_edge(k)
    need(hx(row)==claim['s5_wire_sha256'] and shape_digest(path)==claim['shape_sha256'],
         'edge record/ordered vertices do not match reviewed source')
    return k.wire


def check_row(graph, wire, claim):
    s=bounded_fragment(graph,claim)
    need(tail_key(wire)==int.from_bytes(s,'big'),'PDX wire word does not bind to reviewed physical edge')
    return True


def raw_distance2(pt,path):
    """Nearest rational squared distance in the e5 integer lattice, not metres."""
    need(len(path)>=2, 'expected literal S5 chain')
    x,y=pt; best=None
    for (a,b),(c,d) in zip(path,path[1:]):
        h,k=c-a,d-b; u,v=x-a,y-b
        den=h*h+k*k
        dot=u*h+v*k
        if not den or dot<=0:
            cur=(u*u+v*v,1)
        elif dot>=den:
            cur=((x-c)**2+(y-d)**2,1)
        else:
            cur=((u*k-v*h)**2,den)
        if best is None or cur[0]*best[1]<best[0]*cur[1]:
            best=cur
    return best


def load_one(repo,iso,code,helpers):
    old=frozen(repo,OLD/'pdx_primary_mf5.py')
    secondary=frozen(repo,PREV/'pdx_secondary_mf6.py')
    pdx,cty,orig=old.original_inputs(repo,code,iso)
    r=old.import_helpers(repo,'genesis_001/regional_metadata.py')
    # ISO is already pinned by original_inputs(), then rechecked before its
    # paired MP0 extent is read to reject edition mixing or stale paths.
    old.pin(iso,r.ISOS[code])
    with iso.open('rb') as f:
        pvd=r.read(f,32768,2048)
        ds=r.directory(f,r.ir(pvd[156:190]))
        reg=r.directory(f,ds['DB'])
        [a]=[v for k,v in reg.items() if k.endswith('.MP0')]
        need(0<a[1]<=512*2**20,'unexpected MP0 member extent')
        graph=r.read(f,*a)
    edition=lambda b:b[48:64].split(b'\0',1)[0]
    need(bool(edition(graph)) and edition(graph)==edition(pdx)==edition(cty),'mixed edition family')
    digest=hx(graph)
    return secondary.original_categories(pdx),Graph(graph,digest,helpers),orig|{'MP0_physical_sha256':digest}


def edition(categories, graph):
    orders=('primary','secondary')
    pmap=defaultdict(list)
    s={k:Counter() for k in orders}
    proof={}
    shape_hist=Counter()
    for c in categories:
        for which, rows in enumerate((c.primary,(r for _,rr in c.secondary for r in rr))):
            a=s[orders[which]]
            for r in rows:
                n=tail_key(r.wire)
                a['rows']+=1
                if n>=(MAX_P<<12):
                    a['unsupported_word_values']+=1
                    continue
                p,k=n>>12,n&MASK
                if p>=len(graph.refs):
                    a['parcel_outside']+=1
                    continue
                x,y,xx,yy=graph.boxes[p]
                d=max(0,x-r.x,r.x-xx,y-r.y,r.y-yy)
                a['descriptor_contains']+=d==0
                a['within_100_box_units']+=d<=100
                near=(d<=100)
                pmap[p].append((k,r.x,r.y,which,near))
    for p,items in sorted(pmap.items()):
        raw, start, n = graph.sub(p)
        positions=tuple(graph.geometries(raw,p))
        need(len(positions)==n,'independent S5 readback count')
        cached={}
        # Keep an exact record hash sample for an independent byte-level
        # rebinding control without releasing coordinates or raw PDX rows.
        for k, x,y,which,near in items:
            a=s[orders[which]]
            if k>=n:
                a['edge_outside']+=1
                continue
            a['physical_edge_resolved']+=1
            _,flags,opaque,length,path,_=positions[k]
            a['physical_edge_has_interior']+=len(path)>2
            a['physical_edge_has_external_end']+=bool(flags&0x3000)
            cache=(k,x,y)
            if cache not in cached:
                cached[cache]=raw_distance2((x,y),path)
            v,w=cached[cache]
            a['point_on_exact_polyline']+=v==0
            for rad in (5,20,100,1000):
                a[f'within_{rad}_lattice_units']+=v<=rad*rad*w
            cm=(v+w-1)//w
            a['max_ceil_distance2_lattice_units']=max(a['max_ceil_distance2_lattice_units'],cm)
            if which==1 and 'curved' not in proof and len(path)>2 and near:
                proof['curved']=(EdgeKey(p,k),hx(raw[start+k*S5.size:start+(k+1)*S5.size]),shape_digest(path))
    # No names, exact anchor positions, shape payloads or coordinates leave the receipt.
    witness=proof.get('curved')
    if witness:
        key,raw,shp=witness
        claim={'graph_sha256':graph.sha256,'parcel':key.parcel,'s5':key.edge,
               's5_wire_sha256':raw,'shape_sha256':shp}
        need(bounded_fragment(graph,claim)==key.wire,'detached exact binding failed')
        witness_proof={'word_sha256':hx(key.wire),'physical_word_bound':True}
        for tag,mutation in [('other_graph',{'graph_sha256':'e'*64}),
                             ('other_geometry',{'shape_sha256':'f'*64}),
                             ('outside_s5',{'s5':MASK})]:
            try:
                bounded_fragment(graph,claim|mutation)
            except ValueError:
                witness_proof[f'{tag}_rejected']=True
            else:
                # Real parcel size limit can keep a tagged test in bounds;
                # it still must not match the exact reviewed row/vertices.
                raise ValueError('wrong detached binding accepted')
    else:
        witness_proof={'physical_word_bound':False}
    return {'by_stream':{k:dict(v) for k,v in s.items()},
            'parcel_count':len(graph.refs),'curve_control':witness_proof}


def corpus(repo, media):
    helpers=s5helpers(repo)
    records={}
    sums=defaultdict(Counter)
    # BeNeLux is the only design cohort. Leave the other seven uncalibrated.
    for i in ('7184',*(x for x in CODES if x!='7184')):
        c,g,source=load_one(repo,media/f'CD_{i}.iso',i,helpers)
        v=edition(c,g)
        for side,a in v['by_stream'].items():
            d=sums[side]
            d.update({k:n for k,n in a.items() if not k.startswith('max_')})
            for key,n in a.items():
                if key.startswith('max_'): d[key]=max(d[key],n)
        records[i]=dict(v,source=source)
    return {'schema':'mf007-pdx-road-reference-original-v1','base_commit':BASE,
            'source':records,'totals':{k:dict(v) for k,v in sums.items()},
            'training':'7184','held_out':[k for k in CODES if k!='7184'],
            'wire_offset_from_row_end':12,'wire_type':'BE32','high_field':'parcel','low_12_field':'S5',
            'other_fields_authorized':False,'live_provider':False,'installed':False,
            'full_pdx':False,'route':False,'release':'NO_GO'}


if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    p.add_argument('repo',type=Path);p.add_argument('media',type=Path)
    print(json.dumps(corpus(**vars(p.parse_args())),sort_keys=True,indent=2))

