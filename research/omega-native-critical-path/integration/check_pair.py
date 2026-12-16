"""Independently cross-check the two frozen Breakthrough ZIPs without extracting."""
import argparse
import hashlib
import json
from pathlib import PurePosixPath
from zipfile import ZipFile

PINS = {
    'delta': 'fc26f953e6a88f39c1fae5aa15a8f2ac1c6c26b490e5838f9146a950e33ed724',
    'offline': '94f76f96d5810c2edd6c577aec1a04cb67eebb28aff4b6e8635946e46dae2cb1',
}
def sha(data):
    return hashlib.sha256(data).hexdigest()

def load(path, expected):
    with open(path, 'rb') as f:
        if hashlib.file_digest(f, 'sha256').hexdigest() != expected:
            raise ValueError('archive digest mismatch')
    with ZipFile(path) as z:
        keys = [i.filename for i in z.infolist() if not i.is_dir()]
        if len(keys) != len(set(keys)):
            raise ValueError('duplicate ZIP member')
        if any(PurePosixPath(k).is_absolute() or '..' in PurePosixPath(k).parts for k in keys):
            raise ValueError('unsafe ZIP member')
        manifests = [k for k in keys if PurePosixPath(k).name == 'SHA256SUMS']
        if len(manifests) != 1:
            raise ValueError('expected exactly one manifest')
        manifest = manifests[0]
        prefix = manifest.removesuffix('SHA256SUMS')
        expected = {}
        for line in z.read(manifest).decode('ascii').splitlines():
            digest, name = line.split('  ', 1)
            p = prefix + name.removeprefix('./')
            if p in expected:
                raise ValueError('duplicate manifest member')
            expected[p] = digest
        if set(expected) != set(keys) - {manifest}:
            raise ValueError('archive manifest coverage mismatch')
        for name, digest in expected.items():
            if sha(z.read(name)) != digest:
                raise ValueError('member digest mismatch')
        receipt_name = prefix + ('integration/EVIDENCE.json' if not prefix else 'EVIDENCE.json')
        if receipt_name not in expected:
            raise ValueError('missing receipt')
        raw = z.read(receipt_name)
        return len(expected), raw, {k.removeprefix(prefix): v for k,v in expected.items()}

def verify(delta, offline):
    dc, da, _ = load(delta, PINS['delta'])
    oc, oa, files = load(offline, PINS['offline'])
    if da != oa:
        raise ValueError('archives disagree on receipt')
    e = json.loads(da)
    payload = {k:v for k,v in files.items() if k.startswith(('baseline/', 'address.detached/', 'poi.detached/'))}
    if payload != e['payload_sha256'] or e['native_accepted'] != 0 or e['release'] != 'NO_GO' or e['mountable']:
        raise ValueError('unexpected release/payload state')
    return {'checked_files': {'delta':dc,'offline':oc}, 'same_receipt':True,
            'candidate':e['base_mp0_sha256'],'bound_payload_files':len(payload),
            'offline_types':e['lab_type_count_including_detached'], 'strict_types':e['base_staged_types'],
            'native_accepted':0,'release':'NO_GO'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('delta');p.add_argument('offline')
    a=p.parse_args()
    print(json.dumps(verify(a.delta,a.offline),indent=2,sort_keys=True))
