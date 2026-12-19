#!/usr/bin/env python3
"""Independently bind preserved PBF semantics to one disabled OMEGA 008 MP0.

Produces private source-to-wire evidence, never authorizes routing and never
writes, patches or admits any semantic byte in Siemens-format resources.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import json
import subprocess
import sys
import tempfile

from osm_semantics_009 import (BASE, PBF, SCHEMA, PROFILE_LIMIT, PYOSMIUM, NODE_KEYS, WAY_KEYS,
    compact, digest, frozen, metric_digest, need, parse_xml, recover, relation_projection_hash,
    relation_scope)

OLD=Path('research/omega-native-open-blocker-001/omega_absolute_008/large-graph')
OLD_BASE='547ae45cc486e1aa4175e2dacd371287b5d22064'
OUT='omega009-mp0-lineage-v1'
PUBLISHED='SHA256-MANIFEST.json'


def strict_json(raw):
    def pairs(els):
        out={}
        for k,v in els:
            need(k not in out, 'duplicate JSON key')
            out[k]=v
        return out
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _: need(False,'non-json constant'))


def ordinary(p, cap):
    need(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=cap,'not a bounded ordinary file')
    data=p.read_bytes()
    need(0<len(data)<=cap,'changed file size')
    return data


def pinned_old(repo):
    # Check Git objects instead of trusting a mutually edited working-tree manifest.
    frozen(repo)
    manifest_path=OLD.parent/PUBLISHED
    manifest_raw=subprocess.check_output(['git','-C',str(repo),'show',f'{BASE}:{manifest_path}'])
    manifest=strict_json(manifest_raw)['files']
    for path in (OLD/'large_mp0_008.py',OLD/'independent_topology_008.py',OLD/'overlap_008.py'):
        raw=ordinary(repo/path,2<<20)
        claimed=manifest[str(path.relative_to(OLD.parent))]
        need(claimed=={'bytes':len(raw),'sha256':sha256(raw).hexdigest()}, 'bad pinned old helper: '+str(path))
    sys.path.insert(0,str(repo/OLD))
    from large_mp0_008 import context, load, read_one, MP0, BASE as OLD_CONSUMER
    from overlap_008 import entries
    need(OLD_CONSUMER==OLD_BASE and all(Path(sys.modules[name].__file__).resolve()==
         (repo/OLD/(name+'.py')).resolve() for name in ('large_mp0_008','overlap_008')),
         'loaded wrong old helper')
    return context,load,read_one,entries,MP0


def make_semantic_receipt(raw, *, road_xml_sha, road, semantic, census, scopes, sem_file):
    need(raw=={'schema':SCHEMA,'base_commit':BASE,'pyosmium':PYOSMIUM,
               'input':{'pbf_sha256':PBF,'road_xml_sha256':road_xml_sha},
               'semantic_xml':sem_file,'census':census,'relation_scopes':scopes,
               'relation_projection_sha256':relation_projection_hash(semantic),
               'source_bbox_e7':list(road.bbox),
               'exact_node_and_way_records':True,'exact_direct_and_transitive_touching_restriction_records':True,
               'routing_certified':False,'route_coverage_receipt_issued':False,
               'siemens_semantic_fields_written':False,'release':'NO_GO'}, 'forged/foreign semantic receipt')


def round_lattice(q):
    lo,r=divmod(q,100)
    return lo + (r>50 or (r==50 and lo%2!=0))


def physical_edge(rows,nodes,source_polyline):
    need(1<=len(rows)<=2,'invalid physical multiplicity')
    expected=tuple(tuple(round_lattice(x) for x in p) for p in source_polyline)
    need(expected[0]!=expected[1],'ambiguous physical orientation')
    physical=[]
    for row in sorted(rows,key=lambda r:(r['parcel'],r['s5'])):
        need(tuple(row['source_nodes'])==tuple(sorted(nodes)), 'foreign node identity on physical row')
        xy=tuple(map(tuple,row['xy']))
        need(xy==expected or xy==expected[::-1], 'foreign physical shape')
        external=list(row['external'])
        need(len(external)==2 and all(type(v) is bool for v in external),'unknown physical extent semantics')
        physical.append({'parcel':row['parcel'],'s5':row['s5'],'wire_orientation_vs_osm':
                         (1 if xy==expected else -1),'length_units':row['length_units'],'external':external})
    if len(physical)==2:
        a,b=physical
        need(a['parcel']!=b['parcel'] and a['wire_orientation_vs_osm']==b['wire_orientation_vs_osm']
             and a['length_units']==b['length_units'] and a['external']==[not k for k in b['external']],
             'mismatched reciprocal physical data')
    else:
        need(not any(physical[0]['external']),'missing reciprocal physical data')
    return physical


def evidence_tags(row, keys):
    return [[k,v] for k,v in row.tags if any(k==t or k.startswith(t+':') for t in keys)]


def records(copies,overlay):
    way_rel,node_rel=defaultdict(set),defaultdict(set)
    rel_state={}
    for rid,r in overlay.relations.items():
        rel_state[rid]=relation_scope(r,overlay.nodes,overlay.ways)
        for k,i,_ in r.data:
            if k=='way': way_rel[i].add(rid)
            elif k=='node': node_rel[i].add(rid)
    seen, stats = set(), Counter()
    for (wid,ordinal),rows in sorted(copies.items()):
        way=overlay.ways[wid]
        need(type(ordinal) is int and 0<=ordinal<len(way.data)-1,'unknown OSM occurrence ordinal')
        nodes=way.data[ordinal:ordinal+2]
        endpoints=tuple(overlay.nodes[i] for i in nodes)
        polyline=tuple(e.data for e in endpoints)
        physical=physical_edge(rows,nodes,polyline)
        for r in physical:
            key=r['parcel'],r['s5']
            need(key not in seen, 'physical key has conflicting source identities')
            seen.add(key)
        identity={'way':wid,'version':way.version,'ordinal':ordinal,'nodes':list(nodes)}
        tags_ways=evidence_tags(way,WAY_KEYS)
        tags_nodes=[evidence_tags(n,NODE_KEYS) for n in endpoints]
        rels=sorted(way_rel[wid]|node_rel[nodes[0]]|node_rel[nodes[1]])
        unresolved=any(rel_state[i]!='complete_simple_structure_not_authorized' for i in rels)
        stats.update(logical_edges=1,physical_s5=len(physical),reciprocal_edges=(len(physical)==2),
                     way_semantic_tagged_edges=bool(tags_ways),node_semantic_tagged_edges=any(tags_nodes),
                     touching_restriction_edges=bool(rels),touching_unresolved_restriction_edges=unresolved)
        yield {'source':identity,'source_identity_sha256':metric_digest(identity),
               'shape_e7_lonlat_sha256':metric_digest(polyline),
               'node_versions':[e.version for e in endpoints],
               'way_semantics':tags_ways,'node_semantics':tags_nodes,
               'touching_restrictions':[{'id':i,'version':overlay.relations[i].version,
                                        'scope':rel_state[i]} for i in rels],
               'full_source_tag_state_sha256':metric_digest({'way':way.tags,'nodes':[e.tags for e in endpoints]}),
               'physical':physical}, stats


def emit_ledger(path,copies,overlay,pins,prior_physical):
    need(not path.exists() and not path.is_symlink() and path.parent.is_dir(),'fresh output required')
    with tempfile.NamedTemporaryFile(prefix='.ledger-',dir=path.parent,delete=True) as tmp:
        tmp.write(compact({'schema':OUT,'binding':pins,'routing_certified':False})+b'\n')
        stats={}
        for row,stats in records(copies,overlay):
            tmp.write(compact(row)+b'\n')
        need(stats and stats['physical_s5']==prior_physical['physical_s5'] and
             stats['logical_edges']==prior_physical['logical_edges'] and
             stats['reciprocal_edges']==prior_physical['reciprocal_pairs'],'physical ledger coverage drift')
        tmp.seek(0)
        # Stage validation before creating the fresh output. The private ledger is
        # one record per occurrence, not a native format extension.
        with path.open('xb') as out:
            import shutil
            shutil.copyfileobj(tmp,out,1<<20)
    return dict(stats)


def run(repo_008,repo_007,config,pbf,road_osm,semantic_osm,semantic_receipt,capsule,output):
    frozen(repo_008)
    need(digest(pbf)==PBF,'wrong national PBF')
    rc=strict_json(ordinary(semantic_receipt,1<<20))
    road_sha=digest(road_osm)
    sem_sha=digest(semantic_osm)
    need(rc.get('input')=={'pbf_sha256':PBF,'road_xml_sha256':road_sha} and
         rc.get('semantic_xml')=={'sha256':sem_sha,'bytes':semantic_osm.stat().st_size},
         'mixed road and semantic evidence revision')
    road=parse_xml(road_osm,road_sha,max_bytes=PROFILE_LIMIT)
    sem=parse_xml(semantic_osm,sem_sha)
    need(not road.relations,'road-only witness expected')
    exact,census,scopes=recover(pbf,road)
    # Refuse coherent forgeries of both XML and its receipt. Source re-read is
    # deliberately not replaced by caller-supplied receipts.
    need(exact==sem,'serialized semantics differ from independent exact PBF read-back')
    make_semantic_receipt(rc,road_xml_sha=road_sha,road=road,semantic=sem,census=census,scopes=scopes,
                         sem_file={'sha256':sem_sha,'bytes':semantic_osm.stat().st_size})
    del exact,road
    context,load,read_one,entries,mp0_name=pinned_old(repo_008)
    c,_=context(repo_007)
    cfg,raw,metadata=load(c,config,road_osm)
    manifest,proof,_,_=read_one(repo_007,c,cfg,raw,metadata,capsule)
    p=proof['physical']
    b={'mp0_sha256':p['mp0_sha256'],'capsule_sha256':sha256(manifest).hexdigest(),
       'road_xml_sha256':road_sha,'semantic_xml_sha256':sem_sha,'source_pbf_sha256':PBF}
    need(p['source_sha256']==road_sha and digest(capsule/mp0_name)==b['mp0_sha256'], 'wrong wire binding')
    copies=entries(c,capsule)
    stats=emit_ledger(output,copies,sem,b,p)
    return {'schema':OUT,'base_commit':BASE,**b,
            'semantic_receipt_sha256':digest(semantic_receipt),
            'edge_ledger_sha256':digest(output),'edge_ledger_bytes':output.stat().st_size,
            'edge_census':stats, 'independent_physical_readback':True,
            'physical_graph_unchanged':True,'routing_certified':False,
            'cross_build_physical_keys_reusable':False,'siemens_semantic_fields_written':False,
            'all_relationships_route_resolved':False,'release':'NO_GO'}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('repo-008','repo-007','config','pbf','road-osm','semantic-osm','semantic-receipt','capsule','output'):
        p.add_argument('--'+arg,type=Path,required=True)
    try:
        print(json.dumps(run(**vars(p.parse_args())),sort_keys=True,indent=2))
    except (ValueError,OSError,KeyError,TypeError,subprocess.CalledProcessError) as e:
        p.exit(2,f'BLOCKED: {e}\n')


if __name__=='__main__':
    main()
