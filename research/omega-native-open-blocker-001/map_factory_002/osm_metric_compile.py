#!/usr/bin/env python3
"""Compile a detached OSM straight-edge MP0. This entry point never upgrades H26."""
import argparse
from collections import defaultdict
from hashlib import sha256
from math import cos, floor, hypot, pi
from pathlib import Path
import json
import struct
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'omega-armageddon' / 'factory'))
import osm_lab
from tools.NCDR224_INDEPENDENT_VERIFIER import read as read_parcel
from tools.ncdr231_link.NCDR231_LINK_VERIFY import verify as verify_topology

NAME = 'Region.NON_DRIVABLE_METRIC.mp0lab'
STAMP = 'METRIC-TRANSACTION.json'
ROW = struct.Struct('<4iIHH')
RAD = pi/18_000_000
METHOD = 'ROUND_HALF_UP_1E5_DEG_INT_MID_A6378137_B6356752_3_US_SURVEY_FEET'

def require(ok, why):
    if not ok:
        raise ValueError(why)

def digest(b):
    return sha256(b).hexdigest()

def encode_json(obj):
    return (json.dumps(obj, sort_keys=True, ensure_ascii=True, indent=2, allow_nan=False)+'\n').encode('ascii')

def word(a,b):
    require(a!=b and 0<=a[1]<=9_000_000 and 0<=b[1]<=9_000_000 and abs(b[0]-a[0])<=18_000_000,'outside straight metric domain')
    dx=abs(b[0]-a[0]);dy=abs(b[1]-a[1]);mid=(a[1]+b[1])//2
    L=floor(hypot(dx*cos(mid*RAD)*6378137.0,dy*6356752.3)*RAD*(3937/1200)+.5)
    require(2<=L<2**31,'unsupported length or sentinel')
    return L

def pages(data):
    n=int.from_bytes(data[86:90],'little')
    require(n>=1 and 114+28*n<=len(data),'invalid catalogue')
    cursor=114+28*n
    for p in range(n):
        *box, off, raw, packed = ROW.unpack_from(data,114+ROW.size*p)
        require(off==cursor and raw>0 and packed>0 and off+packed<=len(data),'invalid extent')
        z=zlib.decompressobj()
        block=z.decompress(data[off:off+packed],raw+1)
        require(len(block)==raw and z.eof and not z.unconsumed_tail and not z.unused_data,'invalid parcel stream')
        yield tuple(box),block
        cursor+=packed
    require(cursor==len(data),'trailing bytes')

def coordinates(g,e):
    return tuple(tuple((g['secondary'] if external else g['coordinates'])[i]) for external,i in e['ends'])

def straight(g):
    require(not g['sections'][10] and not g['index'][10][1],'unproved S10 shape in straight compile')
    require(all(not e['flags'] & 0x8000 for e in g['edges']),'unproved S10 shape flag')

def repack(seed,blocks):
    n=len(blocks)
    header=seed[:114]
    trailer=seed[114+24*n:114+28*n]
    require(len(trailer)==4*n and not any(trailer),'unknown catalogue trailer')
    index=bytearray();streams=[]
    cursor=114+28*n
    for box,block in blocks:
        stored=zlib.compress(block,9)
        require(1<=len(stored)<=65535 and 1<=len(block)<=65535 and cursor+len(stored)<=2**32-1,'parcel or file size overflow')
        index+=ROW.pack(*box,cursor,len(block),len(stored))
        streams.append(stored)
        cursor+=len(stored)
    return header+index+trailer+b''.join(streams)

def compile_osm(raw,bbox=None,*,budget=8000):
    seed, baseline=osm_lab.run(None,raw,bbox=bbox,budget=budget,lab_long_s4=True)
    xy,pairs,_,_=osm_lab.derive(raw,bbox,lab_long_s4=True)
    source={}
    for k,nodes in pairs.items():
        shape=tuple(sorted(xy[x] for x in nodes))
        require(shape not in source,'ambiguous source-to-physical geometry')
        source[shape]=(k,nodes,word(*shape))
    built=[]
    for p,(box,page) in enumerate(pages(seed)):
        g=read_parcel(page);straight(g)
        changed=bytearray(page)
        start,count=g['index'][5]
        require(count==len(g['edges']) and len(g['sections'][5])==count*14,'S5 extent')
        for e,row in enumerate(g['edges']):
            shape=tuple(sorted(coordinates(g,row)))
            require(shape in source and row['length_word']==1,'unknown edge or non-placeholder baseline')
            struct.pack_into('<I',changed,start+14*e+10,source[shape][2])
        built.append((box,bytes(changed)))
    data=repack(seed,built)
    baseline_wire=verify_topology(seed,lab_long_s4=True)
    new_wire=verify_topology(data,lab_long_s4=True,serialized_lab=True)
    require(new_wire['logical_edges']==baseline_wire['logical_edges'] and new_wire['links']==baseline_wire['links'],'changed graph topology')
    require(data[:114]==seed[:114] and len(new_wire['parcels'])==len(baseline_wire['parcels']),'changed header or parcel domain')
    records=[]; seen=defaultdict(list)
    for p,((box,old),(newbox,new)) in enumerate(zip(pages(seed),pages(data),strict=True)):
        require(box==newbox and len(old)==len(new),'changed parcel domain')
        ng=read_parcel(new);straight(ng)
        at,n=ng['index'][5]
        unmetric=bytearray(new)
        for e,row in enumerate(ng['edges']):
            points=coordinates(ng,row);shape=tuple(sorted(points))
            k,ends,L=source[shape]
            got=row['length_word']
            require(got==L and row['opaque']==b'\0\0\xff\xff' and not row['flags'] & ~0x3000,'wrong S5 readback')
            struct.pack_into('<I',unmetric,at+14*e+10,1)
            rec=dict(parcel=p,s5=e,xy=points,way=k[0],way_segment=k[1],source_nodes=ends,length_units=got,
                     external=[i[0] for i in row['ends']],provenance=METHOD)
            seen[shape].append(rec);records.append(rec)
        require(bytes(unmetric)==old,'changed a parcel byte outside S5+10')
    require(seen.keys()==source.keys(),'missing source edge')
    reciprocal=0
    for shape,copies in seen.items():
        require(len(copies) in (1,2) and len(set(x['parcel'] for x in copies))==len(copies),'ambiguous physical copies')
        if len(copies)==2:
            a,b=copies
            require(a['xy']==b['xy'] and a['length_units']==b['length_units'] and
                    a['external']==[not i for i in b['external']],'mismatched reciprocal pair')
            reciprocal+=1
        else:
            require(not any(copies[0]['external']),'missing reciprocal copy')
    receipt=dict(schema='osm-metric-mp0-disabled-v1',release='NO_GO',native_accepted=False,drivable=False,
      installable=False,addresses_encoded=False,h26_used=False,source_sha256=digest(raw),
      source_graph_sha256=baseline['source_graph_sha256'],baseline_before_metric_sha256=digest(seed),mp0_sha256=digest(data),
      source_license='© OpenStreetMap contributors, ODbL 1.0; https://www.openstreetmap.org/copyright',
      formula=METHOD,ordinary_words=sum(r['length_units']>=4 for r in records),
      low_words={str(i):sum(r['length_units']==i for r in records) for i in (2,3)},
      records=records,record_count=len(records),logical_count=len(source),reciprocal_pairs=reciprocal,
      excluded_source_incidence=baseline['source']['exclusions'],source_bbox=bbox,requested_parcel_budget=budget,
      physical_parcels=len(built),max_raw=max(len(b) for _,b in built),
      max_stored=max(p['packed_size'] for p in new_wire['parcels']),
      min_length=min(r['length_units'] for r in records),max_length=max(r['length_units'] for r in records),
      no_s10=True,only_s5_length_words_changed_in_decoded_parcels=True,header_preserved=True)
    return data,receipt

def run(source,folder,*,bbox=None,budget=8000,verify=False):
    blob,receipt=compile_osm(source.read_bytes(),bbox,budget=budget)
    expected={NAME:blob,STAMP:encode_json(receipt)}
    if verify:
        require(folder.is_dir() and not folder.is_symlink() and {p.name for p in folder.iterdir()}==set(expected),'unexpected output inventory')
        require(all(not (folder/k).is_symlink() and (folder/k).read_bytes()==v for k,v in expected.items()),'build bytes or receipt mismatch')
    else:
        folder.mkdir()
        made=[]
        try:
            for k,v in expected.items():
                p=folder/k
                with p.open('xb') as f:
                    made.append(p);f.write(v)
        except BaseException:
            for p in made:p.unlink()
            folder.rmdir()
            raise
    return {k:v for k,v in receipt.items() if k!='records'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('source',type=Path);p.add_argument('folder',type=Path)
    p.add_argument('--bbox',nargs=4,metavar=('W','S','E','N'))
    p.add_argument('--parcel-budget',type=int,default=8000);p.add_argument('--verify',action='store_true')
    a=p.parse_args()
    try: print(json.dumps(run(a.source,a.folder,bbox=a.bbox,budget=a.parcel_budget,verify=a.verify),sort_keys=True))
    except (ValueError,OSError) as e:p.exit(2,f'BLOCKED: {e}\n')
