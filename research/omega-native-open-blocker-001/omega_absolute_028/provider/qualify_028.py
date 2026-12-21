"""Drive a real MP0 + typed civic resources + FEA through a pinned O27/O26 host session.
Caller supplies independent producer manifest SHA values. Only receipts, never data, for publication.
"""
import argparse
from collections import defaultdict
import hashlib
import importlib.util
import json
from pathlib import Path
import random
import re
import struct
import time
from container_reader_028 import coords,need,split_page
from resource_provider_028 import Provider,baseline

ROLE={'CT':20,'CL':19,'RT':22,'RL':21,'RD':4,'CTY':3}
SRC='a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36'
GEO='328b7370fed3a72b881ce81b99c2b1d6b0c9c966bd3e91a843f1f404dd80cdb2'
H26_SECTIONS='01fc4c26b41901757d9123040dbb8e77f0c7a0867191f09b7e0c001f25ed51cc'
RD_OLD='21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108'
def hp(p):
    with open(p,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def entry(p,pin):return (p,p.stat().st_size,pin)
def external(p,pin):
    need(hp(p)==pin,'wrong independent manifest digest');return json.loads(p.read_bytes())
def load_legacy(base):
    p=base/'research/omega-native-open-blocker-001/omega_absolute_018/resources/search_read_018.py'
    spec=importlib.util.spec_from_file_location('zip_reader_018',p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    return m
def run(base,mp,mp_pin,search,search_pin,fea,idx,idx_pin,storage):
    begin=time.perf_counter(); sm=external(search/'SEARCH.json',search_pin); nm=external(idx,idx_pin)
    need(sm['schema']=='omega028/physical-search-v1' and nm['schema']=='o28/held-fea-from-physical-mp0/1'
         and sm['source_sha256']==SRC and sm['mp0_sha256']==nm['mp0_sha256']==mp_pin
         and sm['layout'] in ('a','b') and sm['native'] is False and nm['native_atlas'] is False and
         nm['rd_sha256']==sm['files']['RD.NON_DRIVABLE.raw']['sha256'] and nm['search_manifest_sha256']==search_pin,'mixed producer lineage or wrong scope')
    layout=sm['layout']; members={'MP0':entry(mp,mp_pin),'FEA':entry(fea,nm['fea_sha256'])}
    members['FEA.INDEX']=entry(idx,idx_pin);members['SEARCH']=entry(search/'SEARCH.json',search_pin)
    paths={}
    for role in ROLE:
        name=role+'.NON_DRIVABLE.'+('raw' if role=='RD' else 'zip1')
        p=search/name;row=sm['files'][name];paths[role]=p
        need(p.stat().st_size==row['bytes'],'role size');members[role]=entry(p,row['sha256'])
    need(len(sm['files'])==len(ROLE),'unlisted civic member')
    reg=baseline(base);pin=reg.pack(base,storage,'H26-straight',GEO,layout,members)
    rng=random.Random(2802);readbacks={};tests=[]
    with reg.Bundle(base,storage,pin) as b:
        v=Provider(b); q=v.bind_contract(edition_pin=pin,geometry_sha256=GEO,layout=layout,members={k:x[2] for k,x in members.items()})
        # Cross-check logical files via O18's separate sequential implementation; this small-file comparison
        # is a test oracle only, not a requirement of the read path.
        refzip=load_legacy(base);common=None;rd=None
        for role in ROLE:
            data=paths[role].read_bytes()
            if role=='RD':expected=data; stream=lambda:v.open_member(q[role]);pages=0
            else:
                expected,pages=refzip.unpack_physical(data)
                stream=lambda:v.open_zip1(role,expected_sha256=q[role].sha256)
            head=expected[:84]
            need(common is None or head==common,'mixed physical dictionaries');common=head
            k,n,length=struct.unpack_from('<HII',expected,84)
            need(k==ROLE[role] and length==len(expected),'wrong declared role/length')
            if role=='RD':
                need(n==2976 and len(expected)==94+60*n,'wrong RD domain');rd=expected
            probes=0;actual=hashlib.sha256()
            with stream() as a,stream() as twin:
                while piece:=a.read(4093):actual.update(piece)
                need(a.read(1)==b'' and twin.tell()==0,'logical EOF/twin cursor')
                points=[len(expected),0,1,max(0,len(expected)-7)]+list(range(3071,len(expected),3072))
                points += [rng.randrange(len(expected)+1) for _ in range(32)]
                for j in points:
                    twin.seek(j);need(twin.read(31)==expected[j:j+31] and a.tell()==len(expected),'cross-page or boundary read');probes+=1
                need(actual.hexdigest()==hashlib.sha256(expected).hexdigest(),'ZIP1 logical digest')
            readbacks[role]=dict(type='COMPLETE_LAB_DIRECT' if not pages else 'COMPLETE_LAB_ZIP1',physical_sha256=q[role].sha256,
                                 physical_bytes=q[role].size,logical_sha256=actual.hexdigest(),logical_bytes=length,
                                 zip1_pages=pages,random_ranges_checked=probes)
        m=v.open_mp0('MP0',expected_sha256=mp_pin,rd_count=2976);mr=m.audit()
        need(mr['normalized_sections_sha256']==H26_SECTIONS,'changed H26 logical pages')
        f=v.open_fea('FEA',expected_sha256=nm['fea_sha256']);rows=nm['search']
        need(len(rows)==2976 and sorted(p['rd'] for p in rows)==list(range(2976)),'FEA RD index domain')
        # Anchor witness MUST be a named actual S5 endpoint in this edition, not merely nearby.
        wanted={t['rd']:tuple(t['anchor']) for t in rows};found=set();s7=0
        for i in range(len(m.rows)):
            raw=m.page(i);offs,cnt=split_page(raw);local=coords(raw[offs[0]:offs[1]],cnt[0],True);far=coords(raw[offs[2]:offs[3]],cnt[2],False)
            for key,tag,rdid in struct.iter_unpack('<HBI',raw[offs[7]:offs[8]]):
                fl,ia,ib=struct.unpack_from('<H4xHH',raw,offs[5]+14*key)
                if wanted[rdid] in ((far if fl&0x1000 else local)[ia],(far if fl&0x2000 else local)[ib]): found.add(rdid)
                s7+=1
        need(len(found)==len(rows),'missing physical anchor')
        lbl=defaultdict(list)
        for t in rows:lbl[t['cell']].append(t)
        levels=[];fh=hashlib.sha256();checked=0
        for level,entries in enumerate(f.layers):
            nrecords=logical=occupied=0
            for j,(off,sz,l,n) in enumerate(entries):
                data=f.cell(level,j);fh.update(struct.pack('<III',level,j,len(data)));fh.update(data)
                nrecords+=n;logical+=len(data);occupied+=bool(n)
                if level==1 and n:
                    records=sorted(lbl[j],key=lambda t:t['ordinal'])
                    need([t['ordinal'] for t in records]==list(range(n)),'missing physical FEA label ordinal')
                    at=0
                    for t in records:
                        rdid=t['rd'];p=94+60*rdid
                        owner=struct.unpack_from('<I',rd,p)[0];name=rd[p+24:p+60].split(b'\0',1)[0]
                        need(owner==t['cty'] and name==t['name'].encode('ascii'),'FEA/RD identity')
                        x,y=t['anchor']; rec=struct.pack('>BBHiiiB',195,7,0,2,x,y,1)+name+b'\0'+struct.pack('>iiii',x,y,x,y)
                        need(data[at:at+len(rec)]==rec,'physical FEA label/anchor/owner mismatch');at+=len(rec);checked+=1
                    need(at==len(data),'unaccounted FEA label bytes')
            levels.append(dict(cells=len(entries),occupied_cells=occupied,logical_bytes=logical,records=nrecords))
        need(checked==len(rows) and s7==mr['section_counts'][7] and levels[0]['records']==mr['section_counts'][5],'consumer count mismatch')
    return dict(schema='o28/independent-container-provider/1',layout=layout,scope='HOST_LAB_ONLY',edition_pin=pin,producer_search_pin=search_pin,
                producer_graphics_index_pin=idx_pin,mp0_sha256=mp_pin,fea_sha256=nm['fea_sha256'],roles=readbacks,
                mp0=mr,fea_levels=levels,fea_logical_cell_sha256=fh.hexdigest(),rd_to_s7_to_fea_anchors=checked,
                s7_examined=s7,admitted_members=len(members),physical_lab_components=8,metadata_members=2,stored_payload_bytes=sum(x[1] for x in members.values()),
                elapsed_seconds=round(time.perf_counter()-begin,3),gates_promoted=[],real_s8=0,driveable=False,native_accepted=False)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('base','mp','search','fea','idx','storage'):p.add_argument('--'+k,type=Path,required=True)
    for k in ('mp_pin','search_pin','idx_pin'):p.add_argument('--'+k,required=True)
    a=p.parse_args();print(json.dumps(run(**vars(a)),sort_keys=True,indent=2))
