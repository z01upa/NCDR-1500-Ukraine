"""Extend a pinned metric laboratory transaction with only key-proven local edges."""
from pathlib import Path
import json
import os
import struct
import sys
import tempfile
import zlib

from ncdr_mac.native_container import parts, inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read
from lab_metric import (BASE_FILE, OUTPUT_FILE, RECEIPT, sha, require, pinned,
                        source_lengths, reconcile_replicas)

SUFFIX = '.CONFLUENCE_LAB_ONLY'
CANDIDATE = 'Region.confluence.NON_DRIVABLE_FIXTURE.mp0lab'
REPORT = 'CONFLUENCE_LAB_REVISION.json'

def metric_word(mm):
    return (mm*3937+600000)//1200000

def render(geo, metric, source, geo_receipt, recover, metres):
    h, rows, trailer, packed = parts(metric)
    _, grows, _, gpacked = parts(geo)
    indexed = {}
    for i, (r, z) in enumerate(zip(grows, gpacked, strict=True)):
        key = frozenset(read(inflate(z,r[5]))['coordinates'])
        require(key not in indexed, 'duplicate baseline coordinate set')
        indexed[key] = i
    updates = {}
    additions = []
    def accept(part, old, payload, items, old_ids, new_ids, original):
        i = indexed[frozenset(old['coordinates'])]
        require(i not in updates, 'duplicate patch parcel')
        fresh = read(payload)
        before = read(inflate(packed[i], rows[i][5]))
        now = fresh['coordinates']
        require(rows[i][:4] == tuple(fn(x[j] for x in now)
                  for fn,j in ((min,0),(min,1),(max,0),(max,1))), 'changed parcel bounds')
        require(fresh['secondary'] == before['secondary'] and
                len(fresh['edges']) == len(before['edges']) + len(items), 'changed incidence count')
        require(all(not g['sections'][k] and not g['index'][k][1]
                    for g in (before,fresh) for k in (1,3,6,7,8,9,10)),
                'unsupported populated section on changed parcel')
        semantics=lambda g: [(e['flags'],e['opaque']) for e in g['edges']]
        require(semantics(before)==semantics(fresh)[:len(before['edges'])],
                'changed original S5 flags or metadata')
        require(set(old_ids) <= set(new_ids) and len(set(new_ids)) == len(now),'invalid source IDs')
        source_pair = lambda g,ids,e: tuple((f,g['secondary'][j] if f else ids[j]) for f,j in e['ends'])
        old_inc = [source_pair(before,old_ids,e) for e in before['edges']]
        new_inc = [source_pair(fresh,new_ids,e) for e in fresh['edges']]
        require(old_inc == new_inc[:len(old_inc)], 'changed existing endpoint identities or cut')
        require(new_inc[len(old_inc):] == [tuple((False,n) for n in edge) for _,edge in items],
                'lost restored endpoint identities')
        words = [e['length_word'] for e in before['edges']]
        for (way,ordinal),(a,b) in items:
            mm=round(1000*metres(original[a],original[b]))
            word=metric_word(mm)
            require(mm>0 and 0<word<1<<24,'new link length outside lab profile')
            words.append(word)
            additions.append([way,ordinal,a,b,mm,word,i])
        out=bytearray(payload)
        for j,word in enumerate(words):
            struct.pack_into('<I',out,fresh['index'][5][0]+j*14+10,word)
        updates[i]=bytes(out),new_inc,words

    summary=recover(source,geo,geo_receipt,accepted_payload=accept)
    require(updates and len(additions)==summary['edges_represented_in_checked_local_payloads'],
            'missing accepted source incidence')
    require(len({tuple(x[:2]) for x in additions})==len(additions),'duplicate source incidence')
    table=bytearray()
    streams=bytearray()
    for i,(r,z) in enumerate(zip(rows,packed,strict=True)):
        size=r[5]
        if i in updates:
            raw=updates[i][0]
            z=zlib.compress(raw,9)
            size=len(raw)
        table+=struct.pack('<4iIHH',*r[:4],114+28*len(rows)+len(streams),size,len(z))
        streams+=z
    data=h+table+trailer+streams
    # Read physical bytes independently from the writer's in-memory parcel graph.
    vh,vrows,vt,vpacked=parts(data)
    require((vh,vt)==(h,trailer),'container identity changed')
    physical=0
    for i,(r,z) in enumerate(zip(vrows,vpacked,strict=True)):
        require(r[:4]==rows[i][:4],'parcel catalog key changed')
        if i not in updates:
            require(z==packed[i] and r[5:]==rows[i][5:], 'untouched parcel changed')
            physical+=len(read(inflate(z,r[5]))['edges'])
            continue
        g=read(inflate(z,r[5]))
        want,inc,words=updates[i]
        expected=read(want)
        require(g['coordinates']==expected['coordinates'] and g['secondary']==expected['secondary']
                and [e['ends'] for e in g['edges']]==[e['ends'] for e in expected['edges']]
                and [e['length_word'] for e in g['edges']]==words and len(inc)==len(words),
                'independent changed-parcel readback failed')
        physical+=len(words)
    return data,dict(summary=summary,changed_ordinals=sorted(updates),
                     restored_source_incidence=sorted(additions),physical_S5=physical)

def from_args(a, raw, inputs, canonical, write_new):
    base=a.geometry_base
    for folder,suffix,wanted in ((base,'.GEOMETRY_ONLY',{BASE_FILE,'LAB_REVISION.json','source.osm'}),
                                (a.metric_base,'.METRIC_LAB_ONLY',{OUTPUT_FILE,RECEIPT})):
        require(folder and folder.name.endswith(suffix) and folder.is_dir() and not folder.is_symlink()
                and {p.name for p in folder.iterdir()}==wanted
                and all(p.is_file() and not p.is_symlink() for p in folder.iterdir()), 'invalid input envelope')
    require(a.out.name.endswith(SUFFIX) and not a.out.is_symlink(),'confluence-only output required')
    require(pinned(a.geometry_sha256) and pinned(a.metric_sha256),'external SHA-256 pins required')
    geo=(base/BASE_FILE).read_bytes()
    greport=(base/'LAB_REVISION.json').read_bytes()
    metric=(a.metric_base/OUTPUT_FILE).read_bytes()
    mreport=(a.metric_base/RECEIPT).read_bytes()
    require(sha(geo)==a.geometry_sha256 and sha(metric)==a.metric_sha256,'input SHA-256 mismatch')
    gr,mr=json.loads(greport),json.loads(mreport)
    require(gr['schema']=='ncdr-region-geometry-v1' and gr['inputs']==mr['inputs']==inputs
            and mr['schema']=='ncdr-region-metric-experiment-v1'
            and mr['geometry_sha256']==sha(geo) and mr['geometry_receipt_sha256']==sha(greport)
            and gr['release']==mr['release']=='NO_GO','parent revisions do not match')
    sys.path.insert(0,str(a.base/'evidence/omega-megapolis/transport'))
    sys.path.insert(0,str(a.base/'evidence/omega-phoenix/transport'))
    from city_local_coincident import try_recover
    from metric import audit,metres
    lengths=source_lengths(raw,gr['report']['source'],metres)
    original=audit(geo,lengths,metric)
    require(original==mr['audit'] and reconcile_replicas(geo,lengths)==original['reciprocal_pairs'],
            'pinned metric evidence disagrees with readback')
    data,extra=render(geo,metric,raw,gr,try_recover,metres)
    count=len(extra['restored_source_incidence'])
    require(extra['physical_S5']==original['physical_S5']+count,'missing physical incidence')
    result=dict(schema='ncdr-confluence-local-metric-lab-v1',inputs=inputs,
                geometry_sha256=sha(geo),geometry_receipt_sha256=sha(greport),metric_sha256=sha(metric),
                metric_receipt_sha256=sha(mreport),candidate_sha256=sha(data),candidate_bytes=len(data),
                logical_edges=original['logical_segments']+count,reciprocal_pairs=original['reciprocal_pairs'],
                navigation_ready=False,native_route=False,release='NO_GO',**extra)
    def validate(folder):
        require(folder.is_dir() and {p.name for p in folder.iterdir()}=={CANDIDATE,REPORT}
                and all(p.is_file() and not p.is_symlink() for p in folder.iterdir())
                and (folder/CANDIDATE).read_bytes()==data and (folder/REPORT).read_bytes()==canonical(result),
                'confluence transaction differs from verified rebuild')
        return result
    if a.mode=='confluence-verify' or (a.resume and a.out.exists()):
        return validate(a.out)
    require(not os.path.lexists(a.out),'confluence output already exists')
    with tempfile.TemporaryDirectory(dir=a.out.parent,prefix='.confluence-') as t:
        stage=Path(t)/'candidate'
        stage.mkdir()
        write_new(stage/CANDIDATE,data)
        write_new(stage/REPORT,canonical(result))
        validate(stage)
        stage.rename(a.out)
    return result
