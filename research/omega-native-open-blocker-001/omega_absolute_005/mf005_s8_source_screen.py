"""Strict source-only singleton address qualification; no S8 rows are formed."""
from argparse import ArgumentParser
from collections import Counter, defaultdict
from hashlib import sha256, file_digest
from importlib.util import module_from_spec, spec_from_file_location
from math import cos, hypot, radians
from pathlib import Path
from struct import iter_unpack
import json
import re
import sys
from unicodedata import normalize
from xml.etree.ElementTree import iterparse
from zipfile import ZipFile

BASE='a3089824ad20ced023a7b29e815beea52d4ed284'
S8_PIN='b2d7295f380cb959f9b458aba2c3f70db3f9d62f34c8977d876f2795fd57c61b'
S8_PATH='research/omega-native-open-blocker-001/map_factory_003/s8_factory.py'
KIT_PINS=('a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36',
          '65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039')
NO_SNAP='read-only explicit city labels; nearest-edge projection is a reject-only geometry check, not an address assignment'
CITY={'харків':0,'kharkiv':0,'пісочин':1,'pisochyn':1}
DEC=re.compile(r'[1-9][0-9]{0,5}')


def need(ok, why):
    if not ok:
        raise ValueError(why)


def hx(x):
    return sha256(x).hexdigest()


def street(s):
    # Same conservative literal street policy before ASCII key conversion.
    p=str.maketrans({'’':"'",'ʼ':"'",'`':"'",'–':'-','—':'-','‑':'-'})
    x=normalize('NFC',s).casefold().translate(p).split()
    if len(x)>1 and x[0] in ('вул.','вулиця'):
        x=x[1:]
    if len(x)>1 and x[-1] in ('вул.','вулиця'):
        x=x[:-1]
    return ' '.join(x)


def compare_projection(p,a,b):
    """Closest point on a single directed line, not proof of access or side."""
    ref=radians((a[1]+b[1])*.5)
    def relative(q):
        return radians(q[0]-a[0])*cos(ref)*6378137.0,radians(q[1]-a[1])*6356752.3
    dx,dy=relative(b)
    px,py=relative(p)
    span=hypot(dx,dy)
    if not span:
        return None
    t=(dx*px+dy*py)/(span*span)
    off=(dx*py-dy*px)/span
    u=min(1,max(0,t))
    return hypot(px-u*dx,py-u*dy),t,span,off


def choose(p, ordered_options):
    result=[]
    for r,a,b in ordered_options:
        q=compare_projection(p,a,b)
        if q is None:
            return 'unresolved_geometry',None
        result.append((q,r))
    result.sort(key=lambda r:r[0][0])
    if not result or result[0][0][0]>60:
        return 'no_near_same_label_occurrence',None
    q,r=result[0]
    if len(result)>1 and result[1][0][0]-q[0]<3:
        return 'no_clear_nearest_geometry_occurrence',None
    _,t,span,lateral=q
    if min(t,1-t)*span<2:
        return 'projection_not_clearly_in_interior',None
    if abs(lateral)<1:
        return 'projection_near_centerline',None
    return 'single_geometry_hypothesis',(r,t,lateral)


def materialize(inputs, tx, work):
    for p,pin in zip((inputs,tx),KIT_PINS,strict=True):
        with p.open('rb') as f:
            need(file_digest(f,'sha256').hexdigest()==pin,'wrong immutable archive')
    work.mkdir(mode=0o700)
    with ZipFile(inputs) as z:
        with z.open('DUAL-SOURCE.osm') as i, (work/'DUAL-SOURCE.osm').open('xb') as out:
            while b:=i.read(1<<20):
                out.write(b)
    pre='H26-METRIC.NON_DRIVABLE/'
    keep=('H26-MAP-FACTORY-002-MANIFEST.json','private/FINAL-CROSSWALK.private.json',
          'disabled/H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab','disabled/DUAL.NON_DRIVABLE.rdlogical')
    with ZipFile(tx) as z:
        for k in keep:
            p=work/k
            p.parent.mkdir(mode=0o700,exist_ok=True)
            with p.open('xb') as f:
                f.write(z.read(pre+k))


def scan_assets(source,nodes,ways):
    it=iter(parse_elems(source))
    xy={}
    way_rows={}
    addressed=[]
    census=Counter()
    for e in it:
        kind=e.tag
        k=int(e.attrib['id'])
        if kind=='node' and (k in nodes or e.find('tag[@k="addr:housenumber"]') is not None):
            need(k not in xy,'duplicate coordinate node')
            xy[k]=(float(e.attrib['lon']),float(e.attrib['lat']))
        t={k.attrib['k']:k.attrib['v'] for k in e.findall('tag')}
        if kind=='way' and k in ways:
            need(k not in way_rows,'duplicate source way')
            way_rows[k]=(street(t.get('name','')),tuple(int(n.attrib['ref']) for n in e.findall('nd')))
        if t.get('addr:housenumber'):
            census['source_objects_with_explicit_number']+=1
            a=CITY.get(street(t.get('addr:city','')))
            if a is None:
                census['no_exact_explicit_supported_city']+=1
            else:
                s=street(t.get('addr:street',''))
                n=t['addr:housenumber']
                if not s or not DEC.fullmatch(n) or int(n)>262144:
                    census['missing_literal_street_or_unsupported_number']+=1
                else:
                    addressed.append((kind,k,a,s,int(n),t))
    need(ways==way_rows.keys() and nodes<=xy.keys(),'named source endpoints absent')
    return xy,way_rows,addressed,census


def parse_elems(source):
    it=iterparse(source,events=('start','end'))
    _,root=next(it)
    need(root.tag=='osm','wrong source root')
    for ev,e in it:
        if ev=='end' and e.tag in ('node','way','relation'):
            yield e
            root.remove(e)


def run(repo,work):
    p=repo/S8_PATH
    need(hx(p.read_bytes())==S8_PIN, 'prior bounded S8 checker revision differs')
    s=spec_from_file_location('mf005_pinned_author_s8',p)
    m=module_from_spec(s)
    sys.modules[s.name]=m
    s.loader.exec_module(m)
    source=work/'DUAL-SOURCE.osm'
    graph=m.Graph.load(work,source)
    g=graph.named
    xy,ways,addr,c=scan_assets(source,{n for v in g.values() for n in v.source[2:]},
                               {v.source[0] for v in g.values()})
    by_name=defaultdict(set)
    by_rd=defaultdict(set)
    by_edge=defaultdict(dict)
    for v in g.values():
        w,i,a,b=v.source
        lit,ref=ways[w]
        need(lit and ref[i:i+2]==(a,b),'source name or consecutive-node identity mismatch')
        key=(v.city,v.rd)
        by_name[(v.city,lit)].add(v.rd)
        by_rd[key].add(lit)
        x,y=sorted((a,b))     # MF003 verified stored S5 orientation, not digitized way order.
        by_edge[key].setdefault(v.source,(v,xy[x],xy[y]))
    repeats=Counter((city,lit,num) for kind,k,city,lit,num,t in addr)
    results=defaultdict(Counter)
    for kind,k,city,lit,num,t in addr:
        hit=by_name[(city,lit)]
        z=results[city]
        if len(hit)!=1:
            z['no_exact_typed_RD_or_multiple']+=1
            continue
        rd,=hit
        if by_rd[(city,rd)]!={lit}:
            z['competing_literals_in_one_RD']+=1
            continue
        z['exact_source_number_and_typed_RD']+=1
        if repeats[(city,lit,num)]!=1:
            z['repeated_label_in_source_objects']+=1
            continue
        if kind!='node':
            z['geometry_not_a_source_point']+=1
            continue
        if not all(key not in t for key in ('military','access:conditional')) or t.get('access') in ('private','military','no'):
            z['restricted_or_ambiguous_access_tag']+=1
            continue
        call,sol=choose(xy[k],by_edge[(city,rd)].values())
        z[call]+=1
        if sol is None:
            continue
        r,tq,lateral=sol
        if r.copies!=1 or r.s5_length<4:
            z['closest_is_reciprocal_or_short_unsupported']+=1
            continue
        # The bound geometry's offset is a diagnostic hypothesis in the actual
        # stored S5 length units; no lengths, side slot or wire words are emitted.
        projected=int(tq*r.s5_length+0.5)
        _,native_offset=m.position_words(num,num,num,r.s5_length)
        z['eligible_for_singleton_offset_comparison_only']+=1
        if projected==native_offset:
            z['source_projection_agrees_with_isolated_midpoint']+=1
        else:
            z['source_projection_differs_from_isolated_midpoint']+=1
            z['largest_abs_difference_words']=max(z['largest_abs_difference_words'],
                                                  abs(projected-native_offset))
    return dict(schema='mf005-source-only-singleton-preflight-v1',base_commit=BASE,
                kits=list(KIT_PINS),prior_graph_binding_checks_passed=True,
                existing_s8_factory_source_sha256=hx(p.read_bytes()),pinned_graph=m.PINS['mp0'],
                pinned_source=m.PINS['source'],scope=NO_SNAP,
                source_counts=dict(c),by_cty_ordinal={i:dict(results[i]) for i in (0,1)},
                thresholds_m=dict(search=60,ambiguity=3,end_clearance=2,lateral_clearance=1),
                layout='prior MF003 stored orientation and local singleton quantization reused; no semantics derived from proximity',
                native_session_executed=False,legal_access_confirmed=False,typed_s8_entries_written=0,
                no_private_rows_in_receipt=True,release='NO_GO')


if __name__=='__main__':
    q=ArgumentParser(description=__doc__)
    for k in ('repo','exact_h26_kit','frozen_mf002_archive','new_work_directory'):
        q.add_argument(k,type=Path)
    a=q.parse_args()
    materialize(a.exact_h26_kit,a.frozen_mf002_archive,a.new_work_directory)
    print(json.dumps(run(a.repo,a.new_work_directory),sort_keys=True,indent=2))
