"""Copy only the seven pinned author sources into a fresh local release directory."""
import argparse,hashlib,json
from pathlib import Path

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--base',required=True,type=Path)
p.add_argument('fresh',type=Path)
def run(a):
    spec=json.loads((Path(__file__).parent/'SOURCES.json').read_bytes())
    payloads={}
    for item in spec['inputs']:
        b=(a.base/item['path']).read_bytes()
        if hashlib.sha256(b).hexdigest()!=item['sha256']:raise ValueError('source pin mismatch: '+item['name'])
        payloads[item['name']]=b
    a.fresh.mkdir(exist_ok=False)
    for k,b in payloads.items():
        with (a.fresh/k).open('xb') as f:f.write(b)
    if {f.name:f.read_bytes() for f in a.fresh.iterdir()}!=payloads:raise ValueError('source handoff readback mismatch')
    print(json.dumps({'staged':sorted(payloads),'compiled':False,'genuine_sdk':False}))
if __name__=='__main__':run(p.parse_args())
