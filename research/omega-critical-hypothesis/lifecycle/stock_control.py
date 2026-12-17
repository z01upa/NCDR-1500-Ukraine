"""Choose repeatable menu controls directly from the pinned original ISO."""
import json,sys
from pathlib import Path
from optical_paths import read_image
from stationary import contract
from native_address import run

def compact(r):
    return dict(inputs=r['inputs'], input_sha256=r['input_sha256'],
                city={k:r['city'][k] for k in ('city_id','name')},
                road={k:r['road'][k] for k in ('road_id','name')},
                level=r['level'])

def main(iso,module):
    c=contract(iso)
    d=read_image(iso)
    raw={}
    with iso.open('rb') as f:
        for k in ('CT','CL','RT','RL'):
            node=d['nodes']['/DB/BNLZ.'+k]
            if node['kind']!='file':raise ValueError('expected file')
            f.seek(2048*node['lba'])
            raw[k]=f.read(node['size'])
            if len(raw[k])!=node['size']:raise ValueError('short read')
    receipts=[]
    for prefix,label,key in [('BEES','BEESTENMARKT',358290),('OUDE D','OUDE DELFT',357959),('MARKT','MARKT',357983)]:
        r=run(module,raw,'DELFT',prefix)
        if (r['city']['city_id'],r['city']['name'],r['road']['road_id'],r['road']['name'])!=(19007,'DELFT',key,label):
            raise ValueError('menu control mismatch')
        receipts.append(compact(r))
    print(json.dumps(dict(control=c,cases=receipts,scope='original ISO byte extents through unchanged NaviDB name reader/host ABI only',
                          hardware_accepted=False,registration=False,status='NO_GO'),indent=2))
if __name__=='__main__':main(*map(Path,sys.argv[1:]))
