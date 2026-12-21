"""Check all linear geometry and all directly referenced members of restriction declarations.
Predicate matches O23: type beginning 'restriction' or explicit restriction[:*] key.
No relation-descendant completeness or vehicle permissions are inferred.
"""
import argparse,hashlib,json,os,subprocess,tempfile
from pathlib import Path
import osmium
PIN='10637d1d2c66cf2f01afc09493dc42e4c4e44341fbaabc51d0d3045885291552'
def audit(p,tool):
    with open(p,'rb') as f:
        if hashlib.file_digest(f,'sha256').hexdigest()!=PIN:raise ValueError('wrong window generation')
    check=subprocess.run([tool,'check-refs',p],capture_output=True,text=True,env=dict(os.environ,OSMIUM_POOL_THREADS='2'))
    if check.returncode!=0:raise ValueError('not all regional way-node refs resolved: '+check.stderr[-800:])
    wanted=set();rs={}
    for e in osmium.FileProcessor(p,entities=osmium.osm.RELATION):
        t=dict(e.tags)
        if t.get('type','').startswith('restriction') or any(k=='restriction' or k.startswith('restriction:') for k in t):
            refs=[(m.type,m.ref) for m in e.members];wanted.update(refs);rs[e.id]=refs
    if len(wanted)>100000 or len(rs)>10000:raise ValueError('restriction scan exceeds policy')
    present=set()
    for e in osmium.FileProcessor(p).with_filter(osmium.filter.IdFilter(set(i for _,i in wanted))):
        k=e.type_str(),e.id
        if k in wanted:present.add(k)
    missing=wanted-present
    return dict(window_sha256=PIN,all_regional_way_node_refs_present=True,
       way_node_diagnostic=(check.stdout+check.stderr).strip().splitlines(),restriction_relations=len(rs),
       direct_member_occurrences=sum(map(len,rs.values())),distinct_typed_targets=len(wanted),
       missing_direct_targets=len(missing),incomplete_direct_relations=sum(any(k in missing for k in v) for v in rs.values()),
       nested_member_occurrences=sum(k=='r' for v in rs.values() for k,_ in v),
       recursive_relation_closure_claimed=False,release=False)
if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('p');a.add_argument('--tool',default='osmium');print(json.dumps(audit(**vars(a.parse_args())),indent=2))
