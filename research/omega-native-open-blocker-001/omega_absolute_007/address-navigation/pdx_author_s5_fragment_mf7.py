
"""Qualify detached PDX road-reference fragments against the exact held H26 lineage."""
from __future__ import annotations

from argparse import ArgumentParser
from hashlib import file_digest
import json
from pathlib import Path
from struct import Struct,unpack_from
from zipfile import ZipFile

from pdx_road_reference_mf7 import (BASE,OLD,H26_ZIP,H26_XW,SOURCE,MF002,MF006,PROTO,Graph,EdgeKey,
                                   bounded_fragment,frozen,hx,need,shape_digest,s5helpers,strict_json)

PREFIX='H26-METRIC.NON_DRIVABLE/'
CTY_PHYS='9ca79b4ecf9405c38b3b022f9e4469b9bfc4aa1f69b4f9c920360cf4a22dd836'
RD_SHA='21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108'
MANIFEST_SHA='da83ee8195e3510ac8f374c09edd9a07cd355c036c3f589c86c69cbb80afd1ad'
R7=Struct('<HBI')
KOS=EdgeKey(0x50,0x18)


def json_claim(graph,key):
    row,path=graph.checked_edge(key)
    return {'graph_sha256':graph.sha256,'parcel':key.parcel,'s5':key.edge,
            's5_wire_sha256':hx(row),'shape_sha256':shape_digest(path)}


def bind_occurrence(graph, occurrence, expected_source, expected_key, physical_index):
    """Check the reviewed source tuple and typed S5 on its explicitly selected copy.

    The exact source manifest has already been pinned. Numeric graph keys do
    not identify an OSM occurrence across MP0 editions.
    """
    way,ordinal,a,b,plus,_,_,copies=occurrence
    need((way,ordinal,a,b)==tuple(expected_source) and type(plus) is bool and
         (a<b)==plus,'source occurrence/order does not match explicit review')
    need(len(copies) in (1,2),'unsupported physical-copy cardinality')
    if physical_index is None:
        need(len(copies)==1,'reciprocal copies require a reviewed physical index')
        physical_index=0
    need(type(physical_index) is int and 0<=physical_index<len(copies),'physical selector outside occurrence')
    p,s,first,last=copies[physical_index]
    need((p,s)==(expected_key.parcel,expected_key.edge),'physical copy changed across graph')
    w,vertices=graph.checked_edge(expected_key)
    f,_,u,v,_=unpack_from('<HIHHI',w)
    canonical=(bool(f&0x1000),u),(bool(f&0x2000),v)
    need(canonical==(tuple(first),tuple(last)),'physical endpoint binding differs')
    source_claim=json_claim(graph,expected_key)
    key=bounded_fragment(graph,source_claim)
    return key, source_claim


def s7_owner(graph,key,rd,cty):
    b=graph.page(key.parcel)
    off,n,last=unpack_from('<3H',b,28)
    need(46<=off<=last<=len(b) and last-off==n*R7.size,'S7 extent')
    hits=[v for v in R7.iter_unpack(memoryview(b)[off:last]) if v[0]==key.edge]
    need(len(hits)==1 and hits[0][1]==0,'edge does not own an exact local S7 association')
    ordinal=hits[0][2]
    need(len(rd)>=94 and (len(rd)-94)%60==0 and ordinal<(len(rd)-94)//60,
         'S7 RD does not resolve')
    city=unpack_from('<I',rd,94+60*ordinal)[0]
    need(city<len(cty),'S7 RD city not in reviewed CTY')
    return city, ordinal, cty[city][1]


def verify(repo,archive,held):
    with archive.open('rb') as f:
        need(file_digest(f,'sha256').hexdigest()==H26_ZIP,'wrong exact MF002 transaction archive')
    data=held.read_bytes()
    need(hx(data)==MF006,'not the exact held MF006 MP0')
    with ZipFile(archive) as z:
        manifest=z.read(PREFIX+'H26-MAP-FACTORY-002-MANIFEST.json')
        need(hx(manifest)==MANIFEST_SHA,'wrong inherited typed manifest')
        d=strict_json(manifest)
        need(d['native_accepted'] is False and d['release']=='NO_GO','unexpected release state')
        mp0=z.read(PREFIX+d['resources']['MP0']['file'])
        cty=z.read(PREFIX+d['resources']['CTY']['file'])
        rd=z.read(PREFIX+d['resources']['RD']['file'])
        xw=z.read(PREFIX+'private/FINAL-CROSSWALK.private.json')
    need(hx(mp0)==MF002 and hx(xw)==H26_XW and hx(cty)==CTY_PHYS and hx(rd)==RD_SHA,
         'mixed inherited MP0 crosswalk or address hashes')
    need(data[:64]+data[69:]==mp0[:64]+mp0[69:],
         'held graph did not inherit the exact MF002 payload or differs outside the proven local version token')
    old=frozen(repo,OLD/'pdx_primary_mf5.py')
    cities=old.cty_table(old.inflate_author_cty(cty))
    need(len(cities)==2,'wrong authoritative dual CTY')
    cross=strict_json(xw)
    need(cross['summary']['mp0_sha256']==MF002 and cross['summary']['source_sha256']==SOURCE and
         cross['summary']['release']=='NO_GO' and len(cross['records'])==114653,
         'OSM/crosswalk pairing disagreement')
    graph=Graph(data,MF006,s5helpers(repo))
    # Pin every logical source tuple and every physical key *exactly once*
    # before choosing controls. No city/road proof comes from a nearby edge.
    by={}
    seen=set()
    for rec in cross['records']:
        t=tuple(rec[:4])
        need(t not in seen,'duplicate source occurrence ID')
        seen.add(t)
        for i,(p,e,_,_) in enumerate(rec[-1]):
            k=EdgeKey(p,e)
            need(k not in by,'duplicate physical key in inherited crosswalk')
            by[k]=rec,i
    need(len(by)==116090 and len(seen)==114653,'physical source occurrence totals differ')
    here=KOS
    ct,_,__=s7_owner(graph,here,rd,cities)
    need(ct==0,'known Kosmichna fixture not in Kharkiv')
    # For the second city, use a real first typed S7/RD/CTY match in graph
    # order, not a synthetic POI. No OSM or road records leave the receipt.
    piso=None
    duplicate=None
    for parcel in range(len(graph.refs)):
        page=graph.page(parcel)
        beg,count,end=unpack_from('<3H',page,28)
        need(end-beg==R7.size*count,'S7 prefix length')
        for j,marker,ord_ in R7.iter_unpack(memoryview(page)[beg:end]):
            if marker!=0: continue
            key=EdgeKey(parcel,j)
            city=unpack_from('<I',rd,94+60*ord_)[0]
            if piso is None and city==1:
                piso=key
            if duplicate is None and len(by[key][0][-1])==2:
                duplicate=key
            if piso and duplicate:
                break
        if piso and duplicate:
            break
    need(piso is not None and duplicate is not None,'two city and reciprocal controls required')
    controls={}
    for label,k in [('kharkiv_known_control',here),('pisochyn_typed_control',piso),('reciprocal',duplicate)]:
        row,j=by[k]
        city,r,city_sha=s7_owner(graph,k,rd,cities)
        wanted=tuple(row[:4])
        x,typed=bind_occurrence(graph,row,wanted,k,j)
        need(x==k.wire,'unexpected proven edge-width output')
        original=tuple(row[-1])
        reject_ambiguous=False
        if len(original)>1:
            try:bind_occurrence(graph,row,wanted,k,None)
            except ValueError:reject_ambiguous=True
            else:raise ValueError('reciprocal source wrongly used as a unique slot')
            other=EdgeKey(*original[1-j][:2])
            word,_=bind_occurrence(graph,row,wanted,other,1-j)
            need(word!=x,'reciprocal physical identity collapsed')
            try:bind_occurrence(graph,row,wanted,k,1-j)
            except ValueError:pass
            else:raise ValueError('wrong reciprocal copy accepted against original key')
        older=Graph(mp0,MF002,s5helpers(repo))
        try:bounded_fragment(older,typed)
        except ValueError:pass
        else:raise ValueError('mixed MP0 revision accepted despite equal graph body')
        controls[label]={'edge_word_sha256':hx(x),'source_binding_sha256':hx(pack_source(wanted)),
                         'city_ordinal':city,'cty_record_sha256':city_sha,
                         'physical_copies':len(original),'stale_mixed_revision_rejected':True,
                         'unreviewed_copy_rejected_if_ambiguous':reject_ambiguous,
                         'ordered_shape_sha256':typed['shape_sha256'],'exact_s5_sha256':typed['s5_wire_sha256']}
    return {'schema':'mf007-author-pdx-s5-fragment-v1','base_commit':BASE,
            'held_mp0_sha256':graph.sha256,'frozen_mf002_sha256':MF002,'cty_physical_sha256':CTY_PHYS,
            'cty_logical_sha256':hx(old.inflate_author_cty(cty)),'rd_logical_sha256':RD_SHA,
            'source_osm_sha256':SOURCE,'source_occurrence_crosswalk_sha256':H26_XW,
            'input_preserved':True,'physical_s5_bound':len(by),'logical_occurrences_bound':len(seen),
            'graph_body_unmodified':True,'observed_controls':controls,
            'private_data_emitted':False,'created_poi_rows':0,'created_s8_iof_il':0,
            'profile':PROTO,'full_pdx':False,'live_provider':False,'installed':False,'release':'NO_GO'}


def pack_source(t):
    from struct import pack
    return pack('<4q',*t)


if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    for f in ('repo','archive','held'):
        p.add_argument(f,type=Path)
    print(json.dumps(verify(**vars(p.parse_args())),sort_keys=True,indent=2))

