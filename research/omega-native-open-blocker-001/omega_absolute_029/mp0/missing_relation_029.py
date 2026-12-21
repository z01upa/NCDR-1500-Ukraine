"""Check whether unavailable way IDs are direct prerequisites of compiled regions/rules."""
import argparse,collections,contextlib,json,sqlite3,sys,tempfile
from pathlib import Path
from dated_mp0_029 import D,fp,need,ro,setup
def run(base,national,regions,work,osm):
    sys.path.insert(0,str(base/D/'omega_absolute_026/completion/geometry'));import source_closure_026 as s
    need(fp(national)==s.NATIONAL,'wrong exact country PBF')
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tmp=Path(tmp);root=b'r6447143';raw=s.lookup(national,{root},str(osm),tmp,'route')[root]
        parts=s.refs(*s.fields(raw));ways={k for k in parts if k.startswith(b'w')};targets=s.lookup(national,ways,str(osm),tmp,'members')
    missing={int(k[1:]) for k in ways-targets.keys()};present={int(k[1:]) for k in targets};need(len(missing)==1481,'different historical missing set')
    count=collections.Counter(parts);global_occ=sum(x for k,x in count.items() if k[:1]==b'w' and int(k[1:]) in missing)
    mod,n,*_=setup(base);profiles={}
    for profile in ['pisochyn','kharkiv','dnipro','kryvyi-rih','multiregion-windows']:
        geo=regions/(profile+'-a.sqlite');pin,d=mod.qualify(n,geo);need(d['profile']==profile,'wrong profile')
        with contextlib.closing(sqlite3.connect(ro(geo),uri=True)) as db:
            seg=collections.Counter(w for w, in db.execute('select way_id from segments'))
            member=list(db.execute("select relation_id,id,role from members where kind='way'"))
            rf=[x for x in member if x[1] in missing];rp=[x for x in member if x[1] in present]
            profiles[profile]=dict(source_pin=pin,known_local_member_ways=len(present&seg.keys()),known_local_member_segments=sum(seg.get(k,0) for k in present),absent_ways_used_by_segments=len(missing&seg.keys()),absent_way_member_mentions_in_compiled_restrictions=len(rf),restriction_relations_touching_present_members=len({r[0] for r in rp}),restriction_relations_touching_absent_members=len({r[0] for r in rf}))
    return dict(relation=6447143,source_sha256=s.NATIONAL,source_only=True,whole_relation_geometry_closed=False,referenced_way_ids_absent_from_country=len(missing),missing_way_member_occurrences=global_occ,unique_member_ways_present=len(present),profiles=profiles,scope='An absent target has no coordinates here. Absence from enumerated turn dependencies does not localize the missing ways, prove complete regional coverage or continuity of the parent route.',road_permissions=0)
if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__)
    for k in ('base','national','regions','work','osmium'):a.add_argument(k,type=Path)
    print(json.dumps(run(*vars(a.parse_args()).values()),sort_keys=True,indent=2))
