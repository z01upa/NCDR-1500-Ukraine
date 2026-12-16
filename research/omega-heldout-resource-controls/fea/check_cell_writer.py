"""Check complete directory runs against original FEA, retaining only aggregates."""
import argparse
import hashlib
import json
from pathlib import Path
from struct import unpack_from
import zlib
from cell_storage import Cell, emit_cells

def run(path):
    data=path.read_bytes()
    reports=[]
    for level in range(4):
        nx,ny=unpack_from('>II',data,124+76*level)
        at,=unpack_from('>I',data,172+76*level)
        limit=nx*ny
        nonempty=[i for i in range(limit) if unpack_from('>H',data,at+10*i+8)[0]]
        if not nonempty:
            raise ValueError('level has no stock controls')
        runs=set(max(0,min(limit-32,nonempty[(len(nonempty)-1)*q//8]-16)) for q in range(9))
        checked=occupied=nz=0
        for start in sorted(runs):
            finish=min(limit,start+32)
            cells=[]
            a0=unpack_from('>I',data,at+start*10)[0]
            for i in range(start,finish):
                a,n,c,b=unpack_from('>IIHI',data,at+10*i)
                if not 0<=a<=b<=len(data):
                    raise ValueError('storage bounds')
                stored=data[a:b]
                raw=stored if n==b-a else zlib.decompress(stored)
                if len(raw)!=n:
                    raise ValueError('decoded byte count')
                cells.append(Cell(raw,c))
                nz+=int(n!=b-a)
                occupied+=int(c>0)
            end=unpack_from('>I',data,at+finish*10)[0]
            d,p=emit_cells(cells,a0)
            if d!=data[at+start*10:at+finish*10+4] or p!=data[a0:end]:
                raise ValueError('writer bytes differ')
            checked+=finish-start
        reports.append(dict(level=level,runs=len(runs),cells=checked,nonempty=occupied,compressed=nz))
    return dict(sha256=hashlib.sha256(data).hexdigest(),levels=reports)
if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('fea',nargs='+',type=Path)
    print(json.dumps(dict(zlib=zlib.ZLIB_RUNTIME_VERSION,
                         status='PARTIAL_STOCK_FEA_DIRECTORY_AND_PAYLOAD_ONLY',
                         results={p.name:run(p) for p in p.parse_args().fea}),indent=2))
