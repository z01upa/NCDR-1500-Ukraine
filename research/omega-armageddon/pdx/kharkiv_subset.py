"""Compile the explicitly reviewed two-library PDX fixture from primary sources."""
import argparse
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import sys
from xml.etree import ElementTree as ET
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
from bound import LAB_CTY, compile_bound, verify_bound
from compiler import Point

SOURCE='b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52'
BOUNDARY='10125bd52bf074965229170f1cd999a1987aa02410cd3855bc1a43bf9887e2b8'
CTY='99719c98ab982b13aa3bb7ebf1d12a5edde04413828303e33cd22193c88eda07'
RECORD='5c82e445a683c1f3662d5adeb3f254bc4c6e1dab38a991eee43a0ef83fd66665'


def logical_cty(data):
    if (sha256(data).hexdigest()!=CTY or data[:4]!=b'zip\x01'
            or unpack_from('<5I',data,4)!=(3072,272,0,24,88)):
        raise ValueError('wrong pinned single-page CTY')
    dec=zlib.decompressobj()
    plain=dec.decompress(data[24:],273)
    if (not dec.eof or dec.unused_data or dec.unconsumed_tail
            or len(plain)!=272 or sha256(plain).hexdigest()!=LAB_CTY):
        raise ValueError('CTY page mismatch')
    return plain


def ring_contains(x,y,ring):
    inside=False
    for (a,b),(c,d) in zip(ring,ring[1:]):
        delta=(x-a)*(d-b)-(y-b)*(c-a)
        if delta==0 and min(a,c)<=x<=max(a,c) and min(b,d)<=y<=max(b,d):
            return None
        if (b>y)!=(d>y) and (delta<0 if d>b else delta>0):
            inside=not inside
    return inside


def plan(source,boundary):
    if (sha256(source).hexdigest(),sha256(boundary).hexdigest())!=(SOURCE,BOUNDARY):
        raise ValueError('wrong source or boundary revision')
    polygon=json.loads(boundary,parse_float=Decimal)['features'][0]['geometry']
    if polygon['type']!='Polygon':
        raise ValueError('unexpected administrative shape')
    outer,*holes=polygon['coordinates']
    records=[]
    total=0
    for node in ET.fromstring(source).findall('node'):
        tags=dict((t.attrib['k'],t.attrib['v']) for t in node.findall('tag'))
        if tags.get('amenity')!='library':
            continue
        total+=1
        name=tags.get('name:en','')
        if not 0<len(name)<=35 or any(not 32<=ord(ch)<=126 for ch in name):
            continue
        x,y=(Decimal(node.attrib[k]) for k in ('lon','lat'))
        if ring_contains(x,y,outer) is not True or any(ring_contains(x,y,r) is not False for r in holes):
            continue
        records.append((int(node.attrib['id']),Point(name.encode(),b'',0,0,b'KHARKIV',b'',
                                                    round(x*100000),round(y*100000),0,0,0)))
    records.sort()
    if len(records)!=2 or len({k for k,_ in records})!=2 or total!=29:
        raise ValueError('reviewed POI plan changed')
    rows=tuple(p for _,p in records)
    bounds=min(p.x for p in rows)-1,min(p.y for p in rows)-1,max(p.x for p in rows)+1,max(p.y for p in rows)+1
    return (bounds,(100,100),rows,(2,),(1,)),tuple((0,RECORD,'exact') for _ in rows)


def build(source,boundary,cty,raw=None):
    args,claims=plan(source,boundary)
    opts=dict(cty_pin=LAB_CTY,cty_candidate=LAB_CTY,claims=claims,profile='947b-lab')
    logical=logical_cty(cty)
    if raw is None:
        raw,proof=compile_bound(args,logical,**opts)
    else:
        proof=verify_bound(raw,args,logical,**opts)
    return raw, dict(proof,bytes=len(raw),source_sha256=SOURCE,boundary_sha256=BOUNDARY,
                     physical_cty_sha256=CTY,source_library_nodes=29,
                     secondary_policy='EXPLICIT_TEST_SELECTION_ONLY',
                     release='NO_GO',scope='DETACHED_TWO_LIBRARY_POIS',
                     attribution='© OpenStreetMap contributors (ODbL)')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('source','boundary','cty','output'):
        p.add_argument(k,type=Path)
    p.add_argument('--verify',action='store_true')
    a=p.parse_args()
    if not a.output.name.endswith('.NON_DRIVABLE.pdxlab'):
        p.error('output must have .NON_DRIVABLE.pdxlab suffix')
    raw,proof=build(a.source.read_bytes(),a.boundary.read_bytes(),a.cty.read_bytes(),
                   a.output.read_bytes() if a.verify else None)
    if not a.verify:
        with a.output.open('xb') as f:
            f.write(raw)
    print(json.dumps(proof,sort_keys=True))
