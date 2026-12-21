"""Separate typed physical attachment from independent PDX primary/secondary catalogue selection.
Audits public tags in aggregate. No POI location, private address or turn permission is exported.
"""
import argparse,collections,hashlib,json,struct,zipfile
from pathlib import Path
import xml.etree.ElementTree as E
from domains029 import deps,need,pin,js
def run(base,archive,mp,search,manifestpin):
    s,_=deps(base);wr,r,h=s.modules(base)
    p=search/'SEARCH.json';need(pin(p)==manifestpin and pin(archive)==s.H26,'wrong H26 edition/source')
    m=json.loads(p.read_bytes());need(pin(mp)==m['mp0_sha256'] and m['source_sha256']==s.H26 and not m['native'],'wrong MP0')
    rp=search/s.name('RD');need(pin(rp)==m['files'][rp.name]['sha256'],'wrong RD')
    n,rd=r.envelope(rp.read_bytes(),'RD',s.fence(m['mp0_sha256'],m['layout']));im=h.parse_mp0(mp.read_bytes(),n)
    tags={};counts=collections.Counter();memberships=collections.Counter()
    with zipfile.ZipFile(archive) as z:
        w=z.read('FINAL-CROSSWALK.private.json');need(s.sh(w)==h.H26_PINS['crosswalk'],'wrong crosswalk')
        with z.open('DUAL-SOURCE.osm') as f:
            parse=E.iterparse(f,events=('start','end'));_,root=next(parse)
            for event,e in parse:
                if event!='end' or e.tag not in ('node','way','relation'):continue
                tt={a.get('k'):a.get('v') for a in e.iterfind('tag')};ks=[k for k in ('amenity','tourism','shop') if k in tt]
                if ks:
                    counts[e.tag]+=1
                    if e.tag=='node':tags[int(e.get('id'))]=bool(tt.get('name'))
                if e.tag=='relation' and tt.get('type')=='associatedStreet':memberships['associatedStreet_relation_count']+=1
                root.remove(e)
    typed=collections.defaultdict(set);sourceways=collections.defaultdict(set);acc=set()
    for way,ordinal,a,b,forward,left,right,copies in json.loads(w)['records']:
        if a not in tags and b not in tags:continue
        for panel,slot,*ends in copies:
            page=im.parcels[panel];edge=page.edges[slot];need(edge.ends==tuple((f,j) for f,j in ends),'source crosswalk endpoints')
            rid=page.names.get(slot)
            if rid is None:continue
            owner,word=struct.unpack_from('<II',rd,60*rid);need(not word,'unexpected RD style in exact H26')
            for id_ in (a,b):
                if id_ in tags:
                    typed[id_].add((panel,slot,rid,owner));sourceways[id_].add(way);acc.add((id_,way,ordinal,panel,slot,rid,owner))
    return {'scope':'limited real POI intake only; no native POI category mapping, catalogue membership or per-context selectors deduced',
            'source_archive_sha256':pin(archive),'crosswalk_sha256':h.H26_PINS['crosswalk'],'strict_mp0_sha256':pin(mp),'rd_source_manifest':manifestpin,
            'tagged_amenity_shop_tourism_by_type':dict(counts),'nodes_typed_on_named_S5_end':len(typed),'named_nodes_typed_on_named_S5_end':sum(tags[i] for i in typed),
            'single_named_rd_owner':sum(len({(r,c) for p,s,r,c in v})==1 for v in typed.values()),'multiple_named_rd_owners':sum(len({(r,c) for p,s,r,c in v})>1 for v in typed.values()),
            'one_named_S5_physical_candidate':sum(len(v)==1 for v in typed.values()),'more_than_one_named_S5_physical_candidate':sum(len(v)>1 for v in typed.values()),
            'physical_candidate_relation_sha256':s.sh(js(sorted(acc)).encode()),'source_relation_controls':dict(memberships),'catalogue_decisions_issued':0,
            'why':'An exact source node incident to a named S5 is not a designation for either PDX catalogue, its selected entrance/vehicle approach or per-catalogue selector. Equal XY/title cannot supply independent choices. Source associatedStreet is not a PDX declaration.',
            'PDX':'WITHHELD', 'native':False}
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for n in ('base','archive','mp','search'):p.add_argument(n,type=Path)
    p.add_argument('pin');a=p.parse_args();print(js(run(a.base,a.archive,a.mp,a.search,a.pin)))
