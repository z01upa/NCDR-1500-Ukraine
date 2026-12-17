"""Inventory stock FEA shapes and labels; never assign layer semantics."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import json
import struct
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from fea_records import cell, records

PINS={'BNLZ':'dd2f2c4e33c8d74dfd16b759b6280076176e2b9b3e2c2535f30761850d75508b',
      'CEZ':'619beaf54396dba8fdfb96645b43336b3ad8262bb6021c393a5a215422bcb2b4',
      'SCZ':'b9ca0477e74c4bd28c6c1671fe90a6bf661905e986ca0bfce2846e6e4deb9f3b'}


def inventory(data,pin):
    if pin not in PINS.values() or sha256(data).hexdigest()!=pin:
        raise ValueError('independently pinned stock revision required')
    levels=[]
    for level in range(4):
        nx,ny=struct.unpack_from('>II',data,124+76*level)
        by_kind={}
        for index in range(nx*ny):
            raw,count,*_=cell(data,level,index)
            for _,_,r in records(raw,count):
                distinct=len(set(r.points))
                c=by_kind.setdefault(r.kind,Counter())
                c['records']+=1
                c['closed_nontrivial']+=r.points[0]==r.points[-1] and distinct>=3
                c['single_coordinate']+=distinct==1
                c['labelled']+=bool(r.label)
                c['anchor_not_vertex']+=r.anchor not in r.points
                c['nonblank_label']+=bool(r.label.strip())
                c['label_non_ascii']+=any(x>=128 for x in r.label)
        levels.append(dict(level=level,cells=nx*ny,kinds=by_kind))
    return dict(sha256=pin,levels=levels,layers_identified=False,native_accepted=False,release='NO_GO')


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('region',choices=PINS)
    p.add_argument('fea',type=Path)
    a=p.parse_args()
    print(json.dumps(inventory(a.fea.read_bytes(),PINS[a.region]),sort_keys=True))
