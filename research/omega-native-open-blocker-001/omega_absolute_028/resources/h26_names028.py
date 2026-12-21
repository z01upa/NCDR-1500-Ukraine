"""Cross-check whole H26 physical name ownership with exact source OSM and crosswalk.
Do not assert Unicode equivalence for an old ASCII RD label; verify ownership, spelling and lineage separately.
"""
import argparse,collections,contextlib,json,sqlite3,struct,zipfile
from pathlib import Path
from search028 import js,hp,sh,need,modules,H26
GEO='328b7370fed3a72b881ce81b99c2b1d6b0c9c966bd3e91a843f1f404dd80cdb2'
CW='1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7'
def main(repo,geo,archive,mp,edition,pin):
    need(hp(geo)==GEO and hp(archive)==H26 and hp(edition/'SEARCH.json')==pin,'foreign source generation')
    m=json.loads((edition/'SEARCH.json').read_bytes());need(m['mp0_sha256']==hp(mp),'foreign MP0')
    rp=edition/'RD.NON_DRIVABLE.raw';need(m['files'][rp.name]['sha256']==hp(rp),'foreign RD')
    with zipfile.ZipFile(archive) as z:
        b=z.read('FINAL-CROSSWALK.private.json')
    need(sh(b)==CW,'unmatched crosswalk')
    with contextlib.closing(sqlite3.connect(geo.resolve().as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
        ways={i:(s,json.loads(t)) for i,s,t in db.execute('select id,name,tags from ways')}
        seg={(w,i):(a,b) for w,i,a,b in db.execute('select way_id,ordinal,a,b from segments')}
    _,_,h=modules(repo);rd=rp.read_bytes()[94:];im=h.parse_mp0(mp.read_bytes(),len(rd)//60)
    facts=set();seen=set();logical=0
    for w,i,a,bnode,forward,left,right,copies in json.loads(b)['records']:
        need(seg[w,i]==(a,bnode),'different source way endpoints');s,tags=ways[w];keys=set()
        for p,n,*typed in copies:
            pg=im.parcels[p];e=pg.edges[n];need(e.ends==tuple((f,j) for f,j in typed),'different physical endpoints')
            idx=pg.names.get(n);keys.add(idx)
            if idx is not None:
                need((p,n) not in seen,'two owners for physical S7');seen.add((p,n))
        need(len(keys)==1,'ambiguous physical S7 copies');idx=keys.pop()
        if idx is None:continue
        c,attr=struct.unpack_from('<II',rd,60*idx);need(not attr and tags.get('name')==s and s,'missing literal source name')
        for k in ('name','name:uk','name:en','name:uk-Latn'):
            if tags.get(k):facts.add((c,idx,w,k,tags[k]))
        logical+=1
    need(len(seen)==sum(len(q.names) for q in im.parcels),'unwitnessed S7')
    return {'status':'H26_SOURCE_OWNER_AND_SPELLING_PROVENANCE; NOT OEM UNICODE','source_sha256':GEO,'archive_sha256':H26,'crosswalk_sha256':CW,'edition_sha256':pin,'mp0_sha256':hp(mp),
        'physical_s7_checked':len(seen),'logical_named_segments_checked':logical,'rd_count':len({v[1] for v in facts}),'typed_source_ways':len({v[2] for v in facts}),
        'source_name_observations_by_field':dict(collections.Counter(v[3] for v in facts)),'lexical_facts_sha256':sh(js(sorted(facts)).encode()),'grants_driving_access':False}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for s in ('repo','geo','archive','mp','edition'):p.add_argument(s,type=Path)
    p.add_argument('pin');a=p.parse_args();print(js(main(a.repo,a.geo,a.archive,a.mp,a.edition,a.pin)))
