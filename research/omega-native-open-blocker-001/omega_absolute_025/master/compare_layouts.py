"""Independent logical vs physical comparison of two sealed case generations."""
import argparse,collections,contextlib,hashlib,json
import master_cli as m

def inventory(path):
    s=m.FactoryStore(path)
    with s.lock():
        gid,x=s.generation(); get=lambda n:s.object(x['objects'][n]['sha256'])
        f=m.jload(get('frame.json'))
        names={}
        with contextlib.closing(m.source.dbopen(get('geometry.sqlite'))) as db:
            for name,q in dict(logical='SELECT key,way_id,ordinal,a,b,ax,ay,bx,by,length_mm FROM segments ORDER BY key',
                road_names='SELECT id,name,tags FROM ways ORDER BY id',physical='SELECT parcel,slot,key,copy FROM physical ORDER BY parcel,slot',restriction_members='SELECT relation_id,ordinal,kind,id,role,state FROM members ORDER BY relation_id,ordinal').items():
                names[name]=m.osm.digest_rows(db,q)
        with contextlib.closing(m.source.dbopen(get('addresses.sqlite'))) as db:
            names['civic_claims']=m.osm.digest_rows(db,'SELECT * FROM entries ORDER BY kind,id,category')
            names['search_terms']=m.osm.digest_rows(db,'SELECT * FROM terms ORDER BY axis,term,kind,id,category')
        names.update(policy=x['objects']['policy.jsonl']['sha256'],pixels=f['rgb_sha256'])
        return {'generation':gid,'source_sha256':x['source_sha256'],'sha256':names,'layout':x['config']['layout']}
def compare(a,b):
    x,y=inventory(a),inventory(b)
    if x['source_sha256']!=y['source_sha256']:raise ValueError('not the same source edition')
    same={k:v==y['sha256'][k] for k,v in x['sha256'].items()}
    return {'left':x,'right':y,'equal':same,'logical_semantic_visual_equivalent':all(v for k,v in same.items() if k!='physical'),'native_equivalence_asserted':False}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('left');p.add_argument('right');a=p.parse_args();print(json.dumps(compare(a.left,a.right),sort_keys=True,indent=2))
