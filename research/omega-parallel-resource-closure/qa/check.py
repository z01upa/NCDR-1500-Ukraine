"""Read only: verify actual author payloads for both historical profiles."""
from pathlib import Path
from hashlib import sha256
import json
import sys

PINS = {
    'legacy_receipt': '61aa98d166bfbd8f2af3417f381f679dfafefd8213e8414ec63b632979110ee0',
    'structural_receipt': 'fabbaeb0f35fab015d4872b8e548f4d44fe1fc13ce0cd9f66333b165b271c388',
    'autonomous_v2_unchanged_sha256': 'ff2fa13b2e7bebb18568c7d73b083679c6b9e3a27e9e7bef17f0577f9df08917',
}

def require(c):
    if not c:
        raise ValueError('unexpected profile or content')

def data(path, digest):
    require(path.is_file() and not path.is_symlink())
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == digest)
    return raw

def unique(items):
    require(len(dict(items)) == len(items))
    return dict(items)

def verify(matrix, old, city, archive):
    m = json.loads(matrix.read_bytes(), object_pairs_hook=unique)
    for k, digest in PINS.items():
        require(m['verification_basis'][k] == digest)
    require(m['release'] == 'NO_GO' and m['full_city_compile_verified'] is False)
    require(not old.is_symlink() and not city.is_symlink())
    data(archive, PINS['autonomous_v2_unchanged_sha256'])
    first = json.loads(data(old/'SINGLE_REVISION.json', PINS['legacy_receipt']))
    second = json.loads(data(city/'RECEIPT.json', PINS['structural_receipt']))
    names = second['files']
    require({p.name for p in city.iterdir()} == set(names) | {'RECEIPT.json'})
    payloads = {name: data(city/name, digest) for name, digest in names.items()}
    expected = {'MP0': 'Map.NON_DRIVABLE.mp0lab', 'ZONE.CFG': 'ZONE.CFG.disabled',
                'CTY': 'Address.NON_DRIVABLE.ctylab'}
    for kind, name in expected.items():
        row = first['resources'][kind]
        require(data(old/row['artifact'], row['sha256']) == payloads[name])
    require(set(m['resources']) == set(first['resources']))
    for kind, row in m['resources'].items():
        require(row['old_strict'] is (kind in expected))
        require(row['new_structural'] is (kind not in second['missing']))
        require(row['native_accepted'] is False and row['full_compile_verified'] is False)

if __name__ == '__main__':
    if len(sys.argv) != 5:
        raise SystemExit('check.py MATRIX LEGACY CITY VALIDATOR_ZIP')
    verify(*map(Path, sys.argv[1:]))
    print('PASS: byte identity 3 + 8 payloads and v2 ZIP; no city rebuild; NO_GO')
