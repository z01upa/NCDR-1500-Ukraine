"""Rebind a complete named source-way panel to pinned authored H26 RD/CTY.

Output only ordinary *detached* S7 and CT/CL/RT/RL bodies. They need the
historical author edition's RD/CTY and must never be installed as a map.
"""
import argparse
from contextlib import closing
import ctypes
from hashlib import sha256
import importlib.util
import io
import itertools
import json
import os
from pathlib import Path
from struct import iter_unpack, pack, unpack_from
import sys
import tempfile
import zipfile
import zlib

import resource_terms_026 as rt

PACK = '65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039'
RD = '21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108'
MP = '2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f'
CW = '463a8f2d7713c3dcc02d99b97ab08c22c78786b79e3f979029498ded5556cee7'
CTY = '4705928cf468a44073f344da8a5ac8ddecc243183f3d4a0c0f5becd1fa7a40b3'
OLD = '328b7370fed3a72b881ce81b99c2b1d6b0c9c966bd3e91a843f1f404dd80cdb2'
BASE='H26-METRIC.NON_DRIVABLE/'
ROLES=('S7','CT','CL','RT','RL')
need=rt.required
digest=lambda b: sha256(b).hexdigest()

def fmod():
    file=Path(__file__).resolve().parent.parent/'geometry/native_fields_026.py'
    spec=importlib.util.spec_from_file_location('o26geom_for_resource',file)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod

def slot(raw):
    val,_,tail=raw.partition(b'\0')
    need(val and not any(tail),'invalid fixed-width label padding')
    return val

def body(raw,kind,nwidth=None):
    k,n,end=unpack_from('<HII',raw,84)
    need(k==kind and end==len(raw) and (not nwidth or end==94+n*nwidth),'wrong search table extent')
    return n,raw[94:]

def witness(doc,k):
    nodes=doc['edges']
    out=[]
    with closing(rt.ro(k)) as db:
        t=db.execute('select name,tags from ways where id=?',(doc['way_id'],)).fetchone()
        need(t and t[0]==doc['name']==json.loads(t[1]).get('name'),'current/historical display name not identical')
        rows=db.execute('select ordinal,key,a,b,ax,ay,bx,by from segments where way_id=? order by ordinal',(doc['way_id'],))
        for row,e in itertools.zip_longest(rows,nodes):
            need(row is not None and e is not None and
                 tuple(e[k] for k in ('slot','key','a','b'))==row[:4],
                 'historical/current source occurrence or ordered identity mismatch')
            out.append(row)
    return out

def page(d,p):
    total=unpack_from('<I',d,86)[0]; need(0<=p<total,'foreign historical parcel')
    start,size,packed=unpack_from('<IHH',d,114+24*p+16)
    raw=zlib.decompress(d[start:start+packed]);need(len(raw)==size,'wrong parcel size')
    a,n,b,_=unpack_from('<4H',raw,28)
    need(b-a==7*n,'unaligned S7 span')
    table={}
    for i,(s5,mode,rd) in enumerate(iter_unpack('<HBI',raw[a:b])):
        need(mode==0 and s5 not in table,'ambiguous or unsupported historical S7')
        table[s5]=(i,rd)
    return table

def read_historical(data,doc):
    _,r=rt.helpers()
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        read=lambda rel: z.read(BASE+rel)
        mp=read('disabled/H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab')
        rd=read('disabled/DUAL.NON_DRIVABLE.rdlogical')
        ct=r.unpack_physical(read('disabled/DUAL.NON_DRIVABLE.cty.zip1lab'))[0]
        cw=read('private/FINAL-CROSSWALK.private.json')
        search={role:r.unpack_physical(read('disabled/DUAL.NON_DRIVABLE.'+role.lower()+'.zip1lab'))[0] for role in ('CT','CL','RT','RL')}
    need((digest(mp),digest(rd),digest(ct),digest(cw))==(MP,RD,CTY,CW),'wrong archived member')
    _,cityb=body(ct,3,178); n,rdb=body(rd,4,60)
    work=[row for row in json.loads(cw)['records'] if row[0]==doc['way_id']]
    need(len(work)==len(doc['edges']),'historical source occurrence incomplete')
    groups={};s7={};sources=[];cache={}
    for e,rec in zip(doc['edges'],sorted(work,key=lambda x:x[1]),strict=True):
        wid,o,a,b,same,ha,hb,copies=rec
        need((wid,o,a,b)==(doc['way_id'],e['slot'],e['a'],e['b']) and copies,'historical source identity changed')
        owners=set()
        for p,i,_,_ in copies:
            if p not in cache: cache[p]=page(mp,p)
            need(i in cache[p],'historical source copy has no S7')
            s7slot,owner=cache[p][i];owners.add(owner)
            sources.append((e['slot'],p,i,s7slot,owner))
        need(len(owners)==1,'conflicting reciprocal RD owners')
        owner=owners.pop();need(owner<n,'RD pointer outside pinned table')
        rec=rdb[60*owner:60*(owner+1)]
        city,attr=unpack_from('<II',rec); need(attr==0 and city<len(cityb)//178,'unsupported RD→CTY binding')
        name=slot(rec[24:60]);cityrow=cityb[178*city:178*(city+1)]
        need(unpack_from('<I',cityrow)[0]==city,'city slot mismatch')
        town=slot(cityrow[34:110])
        need(len(town)<=36 and len(name)<=45,'unsupported search label width')
        groups.setdefault((city,town),{})[owner]=name
        s7[e['slot']]=owner
    # Proven source owner must exist in the actual historical CL→RT→RL search tables.
    _,cl=body(search['CL'],19,44); _,ctnodes=body(search['CT'],20,14)
    _,rtb=body(search['RT'],22); _,rlb=body(search['RL'],21,61)
    cls=list(iter_unpack('<I36sI',cl));cities=tuple(slot(x[1]) for x in cls)
    noded=r.trie_read(ctnodes,cities); rows=list(iter_unpack('<I3x46s8x',rlb))
    for (city,town),owners in groups.items():
        cityhit=r.lookup(noded,cities,town,exact=True)
        need(len(cityhit)==1 and cls[cityhit[0]][0]==city,'historical city search failed')
        pos=cls[cityhit[0]][2]
        lo,hi,count=unpack_from('<III',rtb,pos)
        need(lo<=hi<len(rows) and pos+12+14*count<=len(rtb),'historical RT slice invalid')
        run=rows[lo:hi+1]; words=tuple(slot(t[1]) for t in run)
        tn=r.trie_read(rtb[pos+12:pos+12+14*count],words)
        for rd_id,name in owners.items():
            hit=r.lookup(tn,words,name,exact=True)
            need(len(hit)==1 and run[hit[0]][0]==rd_id,'historical search did not resolve exact RD')
    return s7,groups,sources

def projection(geo,historical,fields,archive):
    g=Path(geo);h=Path(historical);d=Path(fields)
    rt.pinned_input(g,None)
    need(rt.hfile(h)==OLD,'exact O25 H26 neutral geometry required')
    f=fmod();f.verify(g,d)
    m=json.loads((d/'BUILD.json').read_bytes())
    now=witness(m,g); before=witness(m,h)
    need(now==before,'unchanged ordered nodes but differing exact E7 coordinates')
    p=Path(archive)
    need(p.stat().st_size==11637626,'wrong H26 transaction length')
    data=p.read_bytes();need(digest(data)==PACK,'exact H26 transaction required')
    s7,groups,src=read_historical(data,m)
    w,_=rt.helpers()
    order=sorted(groups,key=lambda k:(k[1],k[0]))
    names=tuple(n for _,n in order)
    need(len(set(names))==len(names),'duplicated historical city display cannot be merged')
    ct,_=w.subtree(names)
    cl,rtb,rl=bytearray(),bytearray(),bytearray();offset=0
    for city,town in order:
        table=sorted((name,rd) for rd,name in groups[(city,town)].items())
        words=tuple(n for n,_ in table)
        tree,n=w.subtree(words)
        cl.extend(pack('<I36sI',city,town,len(rtb)))
        rtb.extend(pack('<III',offset,offset+len(table)-1,n)+tree)
        for name,owner in table: rl.extend(pack('<I3x46s8x',owner,name))
        offset+=len(table)
    wire=dict(S7=b''.join(pack('<HBI',i,0,v) for i,v in sorted(s7.items())),CT=ct,CL=bytes(cl),RT=bytes(rtb),RL=bytes(rl))
    receipt={'schema':'omega026-h26-civic-slice/1','status':'LAB_NON_DRIVABLE_DETACHED_BODIES',
             'way_id':m['way_id'],'profile':m['profile'],'source_sha256':m['source_sha256'],
             'geometry_file_sha256':m['geometry_sha256'],'fields_sha256':rt.hfile(d/'BUILD.json'),
             'historical_geometry_file_sha256':OLD,'transaction_sha256':PACK,'mp0_sha256':MP,
             'rd_sha256':RD,'cty_logical_sha256':CTY,'crosswalk_sha256':CW,
             'historical_copy_count':len(src),'historical_match_digest':digest(rt.js(src).encode()),
             'local_s7_rows':len(s7),'source_edges_e7_equal':len(now),'resource_sha256':{k:digest(v) for k,v in wire.items()},
             'search_scope':'CURRENT SOURCE WAY -> HISTORICAL AUTHOR RD/CTY ONLY','full_wire_roles':[],'real_s8':0,
             'oem_verified':False,'route_target':False,'attribution':'© OpenStreetMap contributors; ODbL 1.0',
             'release':'BLOCKER 001 / NO_GO'}
    return receipt,wire,s7,groups

def verify(geo,historical,fields,archive,out):
    path=Path(out)
    m,w,orig,groups=projection(geo,historical,fields,archive)
    required={r+'.fragment' for r in ROLES}|{'BOUND-RESOURCE.json'}
    need(not path.is_symlink() and {x.name for x in path.iterdir()}==required and
         all(x.is_file() and not x.is_symlink() for x in path.iterdir()),'unexpected bound resource inventory')
    need(json.loads((path/'BOUND-RESOURCE.json').read_bytes())==m,'detached generation mismatch')
    payload={k:(path/(k+'.fragment')).read_bytes() for k in ROLES}
    need(payload==w,'wrong regenerated bytes')
    _,r=rt.helpers()
    s7=dict()
    for e,mode,rd in iter_unpack('<HBI',payload['S7']):
        need(e not in s7 and mode==0,'bad S7 ordinal/mode')
        s7[e]=rd
    need(s7==orig,'S7→historical RD mismatch')
    cls=list(iter_unpack('<I36sI',payload['CL'])); towns=tuple(slot(x[1]) for x in cls)
    nodes=r.trie_read(payload['CT'],towns)
    seen=set();rows=list(iter_unpack('<I3s46s8s',payload['RL'])); exact=0
    for (city,town),owners in groups.items():
        hit=r.lookup(nodes,towns,town,exact=True);need(len(hit)==1 and cls[hit[0]][0]==city,'projected city lookup failed')
        pos=cls[hit[0]][2];lo,hi,count=unpack_from('<III',payload['RT'],pos)
        expected_end=cls[hit[0]+1][2] if hit[0]+1<len(cls) else len(payload['RT'])
        need(pos+12+count*14==expected_end and lo<=hi<len(rows),'projected RT span')
        window=rows[lo:hi+1];ls=tuple(slot(n) for _,_,n,_ in window);tree=r.trie_read(payload['RT'][pos+12:expected_end],ls)
        for owner,name in owners.items():
            sel=r.lookup(tree,ls,name,exact=True);need(len(sel)==1,'projected street lookup failed')
            rd,pad,_,tail=window[sel[0]]
            need(rd==owner and rd not in seen and not any(pad+tail) and rd in s7.values(),'RL→RD→S7 wrong')
            seen.add(rd);exact+=1
    need(len(rows)==len(seen) and set(s7.values())==seen,'missing/extraneous projected claims')
    return {**m,'independent_exact_city_street_joins':exact,'historic_rd_ordinals':sorted(seen)}

def build(geo,historical,fields,archive,out):
    out=Path(out);need(not os.path.lexists(out) and out.name.endswith('.NON_DRIVABLE'),'new .NON_DRIVABLE directory required')
    m,wire,_,_=projection(geo,historical,fields,archive)
    with tempfile.TemporaryDirectory(dir=out.parent) as td:
        d=Path(td)/'slice';d.mkdir()
        for role,b in wire.items():(d/(role+'.fragment')).write_bytes(b)
        (d/'BOUND-RESOURCE.json').write_text(rt.js(m)+'\n')
        result=verify(geo,historical,fields,archive,d)
        lib=ctypes.CDLL(None,use_errno=True);need(hasattr(lib,'renameat2'),'exclusive directory publication unavailable')
        if lib.renameat2(-100,os.fsencode(d),-100,os.fsencode(out),1):
            e=ctypes.get_errno();raise OSError(e,os.strerror(e),out)
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['build','verify'])
    for k in ('geo','historical','fields','archive','out'):p.add_argument(k)
    kw=vars(p.parse_args());action=kw.pop('action');print(rt.js(globals()[action](**kw)))
