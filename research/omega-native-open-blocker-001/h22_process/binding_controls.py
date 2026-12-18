"""Independent author-only crosswalk API controls; no stock or road data."""
import copy
import json

from occurrence_binding import make_binding, require_binding, sha, canon

SRC=b"""<osm version="0.6"><node id="1" lon="1.0000000" lat="2.0000000"/><node id="2" lon="1.0001000" lat="2.0001000"/><way id="3" version="1"><nd ref="1"/><nd ref="2"/><tag k="name" v="ALPHA"/></way></osm>"""
SRC_NEW_VERSION=SRC.replace(b'version="1"><nd',b'version="2"><nd')
SRC_NEW_TAG=SRC.replace(b'v="ALPHA"',b'v="BETA"')
SRC_NEW_COORDS=SRC.replace(b'lon="1.0001000"',b'lon="1.0002000"')
ROWS=[[3,0,1,2,True,[0,0],[0,1],[[0,0,[False,0],[False,1]]]]]
GRAPH="1"*64
OTHER="2"*64
def run(src=SRC,rows=ROWS,graph=GRAPH):
    return make_binding(src,rows,graph,sha(canon(rows)),"3"*64)
base=run()
binding,_,_=base
pin=sha(canon(binding))
require_binding(binding,GRAPH,pin)
original_identity=next(iter(binding["records"]))

changed = {}
for n,s in [("way_version",SRC_NEW_VERSION),("way_tag",SRC_NEW_TAG),("node_coordinates",SRC_NEW_COORDS)]:
    new = next(iter(run(src=s)[0]["records"]))
    if new == original_identity:
        raise AssertionError(f"cache identity ignored {n}")
    changed[n]=True

def reject(f,txt):
    try: f()
    except ValueError as ex:
        if txt not in str(ex): raise
        return txt
    raise RuntimeError("negative control accepted")

forgery=copy.deepcopy(binding)
forgery["records"][original_identity][1][0][0] ^= 1
wrong_head=copy.deepcopy(ROWS)
wrong_head[0][-1][0][2][1]=1
wrong_copy=copy.deepcopy(ROWS)
wrong_copy[0][-1].append(wrong_copy[0][-1][0])
print(json.dumps(dict(live_receipt=False,author_only=True,source_identity_differs=changed,
    rejects={
        "same_ledger_wrong_graph":reject(lambda:require_binding(binding,OTHER,pin),"mixed revision"),
        "same_graph_modified_ledger":reject(lambda:require_binding(forgery,GRAPH,pin),"modified binding"),
        "wrong_head_slot":reject(lambda:run(rows=wrong_head),"wrong local head index"),
        "duplicate_copy":reject(lambda:run(rows=wrong_copy),"incorrect owner pairs")
    }),sort_keys=True,indent=2))
