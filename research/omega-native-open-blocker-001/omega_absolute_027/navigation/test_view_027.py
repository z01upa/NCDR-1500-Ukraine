"""Boundary and stream-integrity controls on an actual built diagnostic view, plus exhaustive small math."""
import argparse,hashlib,io,itertools,json
from pathlib import Path
from view_027 import View,HEAD,ROW,intersects
from viewport_proof import slab
def run(view,body):
    edges=boxes=checks=0
    rects=[(x,y,u,v) for x,y,u,v in itertools.product(range(-1,2),repeat=4) if x<=u and y<=v]
    for s in itertools.product(range(-2,3),repeat=4):
        if s[0:2]==s[2:4]:continue
        for r in rects:
            if intersects(s,r)!=slab(s,r):raise ValueError('contact mismatch')
            checks+=1
    idx=Path(view).read_bytes();wire=Path(body).read_bytes();refusals={}
    def refuse(name,fn):
        try:fn()
        except ValueError as e:refusals[name]=str(e)
        else:raise ValueError(name+' not refused')
    refuse('truncated_row',lambda:View(io.BytesIO(idx[:-1]),io.BytesIO(wire)))
    refuse('foreign_size',lambda:View(io.BytesIO(idx),io.BytesIO(wire+b'!')))
    refuse('extra_index_bytes',lambda:View(io.BytesIO(idx+b'!'),io.BytesIO(wire)))
    def corrupt_member():
        v=View(io.BytesIO(idx),io.BytesIO(wire));row=v.rows[0]
        buf=bytearray(wire);buf[row[1]]^=1
        v=View(io.BytesIO(idx),io.BytesIO(buf));v.query(row[5])
    refuse('changed_target_cell',corrupt_member)
    v=View(io.BytesIO(idx),io.BytesIO(wire));refuse('negative_extent',lambda:v.query((2,3,1,1)))
    return dict(overlap_cases=checks,distinct_closed_rectangles=len(rects),refusals=refusals,sha256=hashlib.sha256(idx).hexdigest())
if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('view');a.add_argument('body');q=a.parse_args()
    print(json.dumps(run(q.view,q.body),sort_keys=True,indent=2))
