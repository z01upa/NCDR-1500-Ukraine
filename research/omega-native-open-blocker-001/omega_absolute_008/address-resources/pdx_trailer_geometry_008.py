"""Audit two PDX trailer selectors against read-only, content-pinned original geometry.

Output is bounded statistical evidence + digests. It never writes/repairs a PDX,
chooses an address or a road, imports a route, or supplies a provider result.
"""
from __future__ import annotations

from argparse import ArgumentParser
from collections import Counter, defaultdict
from dataclasses import dataclass
from fractions import Fraction
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from math import isqrt
from pathlib import Path
from struct import Struct
import subprocess
import sys

BASE = '547ae45cc486e1aa4175e2dacd371287b5d22064'
PREV = Path('research/omega-native-open-blocker-001/omega_absolute_007/address-navigation')
FIVE = Struct('>iiIII')
OBS = Struct('>IiiII')
SCALE = 65536
MANIFEST_CODES = {'7178','7182','7183','7184','7185','7186','7187','7188'}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def upstream(repo):
    need(subprocess.check_output(['git','-C',str(repo),'rev-parse','HEAD'],text=True).strip()==BASE,
         'reader requires the exact unchanged OMEGA 007 base')
    path = repo/PREV/'pdx_road_reference_mf7.py'
    expected = subprocess.check_output(['git','-C',str(repo),'show',f'{BASE}:{PREV}/pdx_road_reference_mf7.py'])
    need(path.read_bytes()==expected, 'frozen OMEGA 007 reader differs')
    spec = spec_from_file_location('mf008_frozen_pdx', path)
    mod = module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def fields(wire):
    need(type(wire) is bytes and len(wire)>=32,'truncated PDX wire row')
    return FIVE.unpack_from(wire,len(wire)-FIVE.size)


@dataclass(frozen=True)
class Projection:
    dx2: Fraction
    arc: Fraction
    total: int
    cross: int
    unique_interior: bool

    @property
    def q(self):
        if self.total==0:
            return None
        f=self.arc/self.total
        return (12*f.numerator+f.denominator)//(2*f.denominator)+1

    @property
    def side(self):
        return 1 if self.cross>0 else 2 if self.cross<0 else 3


def nearest(x,y,shape):
    """Exact rational planar squared distance; fixed-point chord lengths in lattice units."""
    need(len(shape)>=2,'not a polyline')
    hits = []
    length = 0
    for ((a,b),(c,d)) in zip(shape,shape[1:]):
        u,v=c-a,d-b
        i,j=x-a,y-b
        norm=u*u+v*v
        if not norm:
            continue
        chord=isqrt(norm*SCALE**2)
        t=Fraction(max(0,min(norm,i*u+j*v)),norm)
        signed=u*j-v*i
        if t==0: sq=Fraction(i*i+j*j)
        elif t==1: sq=Fraction((x-c)**2+(y-d)**2)
        else: sq=Fraction(signed*signed,norm)
        hits.append((sq,length+t*chord,signed,0<t<1))
        length+=chord
    if not hits:
        a,b=shape[0]
        return Projection(Fraction((x-a)**2+(y-b)**2),Fraction(0),0,0,False)
    shortest=min(t[0] for t in hits)
    same=[t for t in hits if shortest==t[0]]
    sq,arc,side,interior=same[0]
    return Projection(sq,arc,length,side,len(same)==1 and interior)


def example_key(k, x, y, q, side, shape):
    h=sha256(OBS.pack(k,x,y,q,side))
    for pt in shape:
        h.update(Struct('>ii').pack(*pt))
    return h.hexdigest()


def inspect(categories, graph):
    pages=defaultdict(dict)
    raw_stats={k:Counter() for k in ('primary','secondary')}
    for category in categories:
        for stream,rows in (('primary',category.primary),
                            ('secondary',(r for _,bucket in category.secondary for r in bucket))):
            stat=raw_stats[stream]
            for r in rows:
                x,y,k,q,s=fields(r.wire)
                need((x,y)==(r.x,r.y),'independent tail offset differs')
                stat['rows']+=1
                stat[f'class_histogram.{q}']+=1
                stat[f'side_histogram.{s}']+=1
                p,index=divmod(k,4096)
                if p>=len(graph.refs):
                    stat['outside_parcel']+=1
                    continue
                key=(index,x,y,q,s)
                val=pages[p].get(key,0)
                pages[p][key]=val | (1 if stream=='primary' else 2)
    independent=defaultdict(Counter)
    examples={}
    coverage=Counter()
    for p,items in sorted(pages.items()):
        raw,_,count=graph.sub(p)
        geometry=tuple(graph.geometries(raw,p))
        need(len(geometry)==count,'independent original S5 count differs')
        # Each observation is once per graph key, coordinates, class, and side,
        # not once per search alias or index directory.
        for (k,x,y,q,s),source in sorted(items.items()):
            coverage['unique_coordinate_reference_observations']+=1
            coverage[{1:'primary_only',2:'secondary_only',3:'both_streams'}[source]]+=1
            if k>=count:
                coverage['physical_index_outside']+=1
                continue
            _,flags,_,length,shape,_=geometry[k]
            coverage['resolved']+=1
            if not (1<=q<=7 and 1<=s<=3):
                coverage['out_of_selector_domain']+=1
                continue
            projection=nearest(x,y,shape)
            g=independent['curve' if len(shape)>2 else 'straight']
            g['observations']+=1
            if projection.q is None:
                g['degenerate_polyline']+=1
                continue
            now=projection.q
            g[f'class_matrix.stored_{q}.projected_{now}']+=1
            g['nearest_class_match']+=now==q
            g['middle_class_rows']+=q==4
            g['middle_class_without_projected_midpoint']+=q==4 and now!=4
            g['endclass_without_projected_endbin']+=q in (1,7) and now!=q
            g['nonmiddle_nearest_class_match']+=q!=4 and now==q
            g['nonmiddle_rows']+=q!=4
            g['distance_within_ten_lattice_units']+=projection.dx2<=100
            g[f'side_matrix.stored_{s}.projected_{projection.side}']+=1
            # Keep failures away from quantized road centre and shared vertices.
            robust=projection.unique_interior and 4<=projection.dx2<=100
            if robust:
                g['robust_side_observations']+=1
                g[f'robust_side_matrix.stored_{s}.projected_{projection.side}']+=1
                if s in (1,2) and s!=projection.side:
                    examples.setdefault('strict_native_side_not_planar_sign',
                                        example_key((p<<12)|k,x,y,q,s,shape))
            if q==4 and now not in (3,4,5) and projection.unique_interior:
                examples.setdefault('middle_class_not_near_polyline_midpoint',
                                    example_key((p<<12)|k,x,y,q,s,shape))
            if now==q and robust and projection.side==s:
                examples.setdefault('consistent_directional_control',
                                    example_key((p<<12)|k,x,y,q,s,shape))
            if s==3 and robust:
                examples.setdefault('class_three_not_assertable_centerline',
                                    example_key((p<<12)|k,x,y,q,s,shape))
    return {'stream_distributions':raw_stats,'geometry_deduplicated':independent,
            'coverage':coverage,'examples_sha256':examples}


def experiment(repo, originals):
    m=upstream(repo)
    report={}
    for item in originals:
        code,sep,where=item.partition('=')
        need(sep and code in MANIFEST_CODES and code not in report,
             'use a unique original edition as NNNN=/path/to/user-owned.iso')
        cats,graph,pins=m.load_one(repo,Path(where),code,m.s5helpers(repo))
        report[code]={'source':pins}|inspect(cats,graph)
    need(bool(report),'no editions')
    return {
        'schema':'omega-008-pdx-trailer-geometry-replay-v1','base_commit':BASE,
        'calibration':'7184','holdouts':sorted(set(report)-{'7184'}),'editions':report,
        'wire_fields':['x','y','physical_s5_reference','class_candidate','side_candidate'],
        'projection_method':'unscaled e5 lattice, exact squared distance, Q16 chord accumulation',
        'component_only':False,'entire_pdx_authored':False,'native_or_physical_confirmed':False,
        'topological_arrival_or_access_proven':False,'device_usable':False,'status':'NO_GO',
    }


if __name__=='__main__':
    parser=ArgumentParser(description=__doc__)
    parser.add_argument('--repo',type=Path,required=True)
    parser.add_argument('--original',action='append',required=True)
    args=parser.parse_args()
    print(json.dumps(experiment(args.repo,args.original),sort_keys=True,indent=2))

