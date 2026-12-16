"""Closed structural address transaction. No runtime registration or media output."""
import argparse, hashlib, json, os, stat
from pathlib import Path
from tempfile import TemporaryDirectory

from gate import PINS, publish_exclusive
from channel_audit import audit

MP0 = 'Map.NON_DRIVABLE.mp0lab'
CFG = 'ZONE.CFG.disabled'
SOURCE_INDEX = '4f97314f3a98054b390383d7376f221aa1536fb13f62bd27073fe06a50bdb344'
REFERENCE_AUDIT = '94425b397f2cbbc375d51b02e29be119ab0cb3ac195678e6f49161549d158dec'
SUFFIX = '.STRICT_ADDRESS_LAB_ONLY'
ADDRESS = {k:f'Address.NON_DRIVABLE.{k.lower()}lab' for k in ('CT','CL','RT','RL','RD','CTY')}
KEYS = set(ADDRESS.values()) | {MP0,CFG,'RECEIPT.json'}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def require(ok, message):
    if not ok:raise ValueError(message)

def read(path, limit=1_500_000):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_size<=limit,'invalid file')
        data=f.read(limit+1)
        require(len(data)<=limit,'file too large')
        return data
def report(blobs,index,reference):
    require(sha(index)==SOURCE_INDEX and sha(reference)==REFERENCE_AUDIT,'foreign proof revision')
    require(sha(blobs[MP0])==PINS[MP0] and sha(blobs[CFG])==PINS[CFG],'MP0 or disabled config mismatch')
    expected=json.loads(reference)
    actual=audit({k:blobs[v] for k,v in ADDRESS.items()},json.loads(index)['index'])
    keys=('ranges','tree','unique_source_segments','sha256')
    require(actual=={k:expected[k] for k in keys},'structural address proof or bytes mismatch')
    return dict(profile='947b-structural-address-v2',structural_resource_types=8,
                base_strict_unchanged=3,addresses=actual['tree']['queries'],native_accepted=0,mountable=False,address_graph_link=False,
                missing=['IOF','IL','FEA','PDX'],s8_present_in_mp0=False,
                release='NO_GO',files={k:sha(v) for k,v in sorted(blobs.items())})
def verify(path,index,reference):
    require(path.name.endswith(SUFFIX) and not path.is_symlink() and {p.name for p in path.iterdir()}==KEYS,'wrong package')
    blobs={k:read(path/k) for k in KEYS-{'RECEIPT.json'}}
    r=report(blobs,index,reference)
    canonical=(json.dumps(r,sort_keys=True,indent=2)+'\n').encode('utf-8')
    require(read(path/'RECEIPT.json')==canonical,'noncanonical or mismatched package receipt')
    return r

def stage(a,index,reference):
    require(a.dest.name.endswith(SUFFIX) and not os.path.lexists(a.dest),'new explicit LAB_ONLY destination required')
    blobs={MP0:read(a.base/MP0),CFG:read(a.base/CFG)}
    for k in ('RT','RL','CTY'):blobs[ADDRESS[k]]=read(a.global_address/f'GLOBAL.NON_DRIVABLE.{k.lower()}lab')
    for k in ('CT','CL'):blobs[ADDRESS[k]]=read(a.prefix/f'{k}.zip1.synthetic')
    blobs[ADDRESS['RD']]=read(a.rd)
    r=report(blobs,index,reference)
    with TemporaryDirectory(dir=a.dest.parent) as tmp:
        q=Path(tmp)/('checked'+SUFFIX);q.mkdir()
        for k,v in blobs.items():(q/k).write_bytes(v)
        (q/'RECEIPT.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n')
        require(verify(q,index,reference)==r,'post-staging mismatch')
        publish_exclusive(q,a.dest)
    return r

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('index',type=Path);p.add_argument('reference',type=Path)
    sub=p.add_subparsers(dest='mode',required=True)
    st=sub.add_parser('stage')
    for k in ('base','global_address','prefix','rd','dest'):st.add_argument(k,type=Path)
    for k in ('verify','release'):sub.add_parser(k).add_argument('path',type=Path)
    a=p.parse_args()
    try:
        i=read(a.index);ref=read(a.reference)
        r=stage(a,i,ref) if a.mode=='stage' else verify(a.path,i,ref)
        print(json.dumps(r,sort_keys=True,indent=2))
    except (OSError,ValueError, KeyError) as e:p.exit(2,f'blocked: {e}\n')
    if a.mode=='release':p.exit(3)

if __name__=='__main__':main()
