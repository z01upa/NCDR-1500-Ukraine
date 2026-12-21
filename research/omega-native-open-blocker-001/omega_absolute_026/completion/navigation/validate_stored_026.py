"""Independent opening of exact pinned semantic machine; supplied sequence only, no route finding."""
import argparse,json,re
from pathlib import Path
from semantic_machine_026 import evaluate,pin
def open_component(store,h):
    if not re.fullmatch('[0-9a-f]{64}',h):raise ValueError('invalid external SHA256')
    p=Path(store)/h
    if p.is_symlink() or not p.is_file():raise ValueError('not a stored file')
    b=p.read_bytes()
    if pin(b)!=h:raise ValueError('stored content changed')
    return json.loads(b)
def validate(store,machine_sha,request):
    m=open_component(store,machine_sha)
    if m.get('schema')!='omega026/logical-machine/1':raise ValueError('wrong compiled schema')
    t=open_component(store,m['topology_sha256'])
    return evaluate(t,m,request)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('store');p.add_argument('machine_sha');p.add_argument('private_sequence');a=p.parse_args()
    print(json.dumps(validate(a.store,a.machine_sha,json.loads(Path(a.private_sequence).read_bytes())),sort_keys=True))
