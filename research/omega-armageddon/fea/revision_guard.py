"""Cross-check a full-resolution synthetic road plan against a pinned graph census."""
from hashlib import sha256
import json
from pathlib import Path

def require(flag, message):
    if not flag:
        raise ValueError(message)

def key(value):
    require(isinstance(value, list) and len(value)==2 and
            all(type(v) is int and v>=0 for v in value), "invalid physical head key")
    return tuple(value)

def read(path):
    def unique(pairs):
        d=dict(pairs)
        require(len(d)==len(pairs), "duplicate JSON field")
        return d
    return json.loads(Path(path).read_bytes(),object_pairs_hook=unique)

def compare(plan, census, mp0):
    revision=sha256(mp0).hexdigest()
    require(plan['mp0_sha256']==census['file_sha256']==revision, "MP0 revision mismatch")
    nodes={}
    for raw_k,xy in census['logical_keyed_nodes']:
        k=key(raw_k)
        require(k not in nodes, "duplicate source head")
        nodes[k]=xy
    edges=set()
    for raw_edge in census['logical_keyed_edges']:
        u,v=map(key,raw_edge)
        e=tuple(sorted((u,v)))
        require(u in nodes and v in nodes and u!=v and e not in edges, "invalid source edge")
        edges.add(e)
    observed=set()
    coincident_paths=0
    shapes=set()
    for f in plan['features']:
        if 'road_heads' not in f['properties']:
            require(f['geometry']['type']!='LineString',"unbound line feature")
            continue
        u,v=map(key,f['properties']['road_heads'])
        e=tuple(sorted((u,v)))
        require(e in edges and e not in observed,"wrong or repeated graph edge")
        points=f['geometry']['coordinates']
        require(f['geometry']['type']=='LineString' and len(points)>=2 and
                points[0]==nodes[u] and points[-1]==nodes[v],"road endpoint geometry mismatch")
        require(f['properties']['masks'][0] is not None,"road absent at full resolution")
        observed.add(e)
        geometry=tuple(map(tuple,points))
        shape=min(geometry,geometry[::-1])
        coincident_paths+=shape in shapes
        shapes.add(shape)
    require(observed==edges,"graph coverage mismatch")
    return dict(scope="SYNTHETIC_NO_GO",mp0_sha256=revision,
                keyed_road_paths=len(observed), coincident_shape_repeats=coincident_paths)

if __name__=="__main__":
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('plan','independent_census','mp0'):
        p.add_argument(name,type=Path)
    a=p.parse_args()
    print(json.dumps(compare(read(a.plan),read(a.independent_census),a.mp0.read_bytes()),sort_keys=True))
