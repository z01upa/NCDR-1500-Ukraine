
"""Compose the frozen primary writer and evidence-bounded secondary writer.

The shared graph/CTY provenance is checked before bytes are written. This is
one detached category, not a PDX resource and never an installable payload.
"""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from pdx_secondary_mf6 import BASE, TREE, Grid, need, parse_row, compile_secondary

LIMIT=64<<20
PIN_NAMES={'mp0_sha256','physical_cty_sha256','logical_cty_sha256','input_rows_sha256',
           'design_sha256'}
DESIGN={'mode','grid','selection'}
SUFFIX='.NON_DRIVABLE.pdx-dual'


def digest(data):
    return sha256(data).hexdigest()


def unique_json(data):
    def unique(items):
        d=dict(items)
        need(len(d)==len(items),'duplicate JSON fields')
        return d
    return json.loads(data,object_pairs_hook=unique)


def read(path,upper):
    with path.open('rb') as f:
        b=f.read(upper+1)
    need(0<len(b)<=upper,'input byte extent')
    return b


def compile_dual(repo,mp0,physical_cty,manifest,plan,claim):
    need(type(claim) is dict and set(claim)==PIN_NAMES and all(
         type(v) is str and re.fullmatch('[a-f0-9]{64}',v) for v in claim.values()),
         'five explicit upstream SHA-256 pins required')
    need(digest(plan)==claim['design_sha256'],'unreviewed grid/mode or membership plan')
    from importlib.util import module_from_spec, spec_from_file_location
    prior=repo/TREE/'omega_absolute_005/pdx_primary_mf5.py'
    need(digest(prior.read_bytes())=='d3f6f36e4c8fa626ba68b26645adc8295723ef02ad304f06a69284477288a127','frozen MF005 primary writer changed')
    spec=spec_from_file_location('mf006_frozen_primary',prior)
    upstream=module_from_spec(spec);spec.loader.exec_module(upstream)
    d=unique_json(plan)
    need(type(d) is dict and set(d)==DESIGN and isinstance(d['grid'],list) and len(d['grid'])==6 and
         type(d['selection']) is list and len(d['selection'])>0,
         'explicit grid, primary mode and ordered selected row ordinals required')
    g=Grid(*d['grid'])
    cty=upstream.inflate_author_cty(physical_cty)
    binding=upstream.Binding(**{k:v for k,v in claim.items() if k!='design_sha256'})
    idx,body,proof=upstream.compile_bound_primary(d['mode'],mp0,physical_cty,cty,manifest,binding)
    # Re-read independently with no reuse of the primary writer's row windows.
    decoded=[]
    p=0
    while p<len(body):
        r,p=parse_row(body,p,len(body))
        decoded.append(r)
        g.key(r.x,r.y)
    ords=d['selection']
    need(len(decoded)==proof['rows'],'independent primary count differs')
    need(all(type(i) is int and 0<=i<len(decoded) for i in ords) and len(set(ords))==len(ords),
         'invalid or repeated primary occurrence selector')
    selected=[decoded[i] for i in ords]
    candidate_cities={}
    expected={r.without_city for r in decoded}
    for r in selected:
        need(candidate_cities.setdefault(r.without_city,r.city)==r.city,
             'review must choose one city per projected POI identity')
    need(set(candidate_cities)==expected,'secondary plan omits a reviewed primary POI identity')
    dx,data=compile_secondary(g,(r.wire for r in selected))
    out={'PRIMARY-INDEX.bin':idx,'PRIMARY-ROWS.bin':body,
         'SECONDARY-INDEX.bin':dx,'SECONDARY-ROWS.bin':data}

    info={'schema':'mf006-detached-bound-pdx-dual-v1','base_commit':BASE,'input_pins':claim,
          'grid':d['grid'],'nx':g.nx,'ny':g.ny,'primary_mode':d['mode'],
          'primary_count':len(decoded),'secondary_count':len(selected),
          'primary_buckets':len(idx)//12,'secondary_buckets':len(dx)//12,
          'retained_projected_primary_poi':len(expected),
          'membership_is_explicit_review_not_automatic':True,
          'secondary_only_stock_aliases_out_of_scope':True,
          'profile':'NON_DRIVABLE','release':'NO_GO','full_pdx':False,
          'typed_city_or_graph_claim_is_binding_only':True,
          'native_map_open':False,
          'sha256':{k:digest(v) for k,v in sorted(out.items())}}
    return out,info


def build(repo,mp0,cty,rows,design,binding,output):
    need(output.name.endswith(SUFFIX) and output.name!=SUFFIX and not output.is_symlink(),
         'must use fresh detached .NON_DRIVABLE.pdx-dual directory')
    need(not output.exists(),'detached output already exists')
    b,info=compile_dual(repo,read(mp0,128<<20),read(cty,LIMIT),read(rows,LIMIT),read(design,LIMIT),
                        unique_json(read(binding,4096)))
    output.mkdir(mode=0o700)
    for name,data in b.items():
        with (output/name).open('xb') as f:
            f.write(data)
    with (output/'DETACHED-PROOF.json').open('x',encoding='ascii',newline='\n') as f:
        f.write(json.dumps(info,sort_keys=True,indent=2)+'\n')
    return info


if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    for j in ('repo','mp0','cty','rows','design','binding','output'):
        p.add_argument('--'+j,type=Path,required=True)
    print(json.dumps(build(**vars(p.parse_args())),sort_keys=True,indent=2))

