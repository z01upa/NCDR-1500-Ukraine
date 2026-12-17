"""Bind independently verified detached address shards to the exact 947b lab set."""
import argparse
import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

import gate

INDEX = '4f97314f3a98054b390383d7376f221aa1536fb13f62bd27073fe06a50bdb344'
REBIND = 'c86ef418daa46988f5b867227b465d4ab3fcb9f1e462413788940773f198c6ea'
TYPES = ('CT', 'CL', 'RT', 'RL')
PDX = '1e5a8018bcc8c2b908cc87142900b1de3c1b0917ac8e7856798b65e53d877c58'

def sha(data):
    return hashlib.sha256(data).hexdigest()

def read(path, digest, max_size=1_500_000):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f'invalid input kind: {path.name}')
    with path.open('rb') as f:
        data = f.read(max_size + 1)
    if len(data) > max_size or sha(data) != digest:
        raise ValueError(f'invalid bytes: {path.name}')
    return data

def inputs(base, prefix, pair, rebind, pdx=None):
    blobs = {f'baseline/{k}': v for k, v in gate.load(base).items()}
    index = json.loads(read(prefix / 'index.json', INDEX))
    paired = json.loads(read(rebind, REBIND))
    if paired['candidate_sha256'] != gate.PINS['Map.NON_DRIVABLE.mp0lab']:
        raise ValueError('candidate mismatch')
    if not (len(index['parts']) == len(paired['shards']) == 11):
        raise ValueError('shard count mismatch')
    for n, (prefix_shard, pair_shard) in enumerate(zip(index['parts'], paired['shards'], strict=True)):
        if (prefix / str(n)).is_symlink():
            raise ValueError('symlinked prefix shard')
        for k in TYPES:
            name = f'{k}.zip1.synthetic'
            blobs[f'address.detached/{n}/{name}'] = read(prefix / str(n) / name, prefix_shard[k])
        for k in ('RD', 'CTY'):
            blobs[f'address.detached/{n}/{k}.lab'] = read(pair / f'{n}.{k}.lab', pair_shard[k])
    baseline = set(gate.KEYS) - set(gate.receipt(gate.load(base))['missing'])
    supplement = {*TYPES, 'RD'}
    if pdx is not None:
        blobs['poi.detached/LIBRARIES.NON_DRIVABLE.pdxlab'] = read(pdx, PDX)
        supplement.add('PDX')
    types = sorted(baseline | supplement)
    report = {
        'scope': 'offline research package of shard projections; not a native transaction',
        'source_attribution': '© OpenStreetMap contributors, ODbL',
        'pdx_stock_category_and_city_mapping': False,
        'base_mp0_sha256': paired['candidate_sha256'], 'release': 'NO_GO',
        'mountable': False, 'native_accepted': 0, 'base_staged_types': len(baseline),
        'lab_type_count_including_detached': len(types), 'lab_types_including_detached': types,
        'absent_even_as_payload': sorted(set(gate.KEYS) - set(types)),
        'new_detached_types': sorted(set(types)-baseline), 'address_shards': 11,
        'provenance': {'old_prefix_index_sha256': INDEX, 'physical_947b_rebind_receipt_sha256': REBIND},
        'host_keys': paired['total_keys'], 'host_segments': paired['verified_segments'],
        's8_entries': paired['s8_entries'], 'native_search': False,
        'payload_sha256': {k: sha(v) for k, v in sorted(blobs.items())},
    }
    return blobs, report

def compose(base, prefix, pair, rebind, destination, pdx=None):
    if not destination.name.endswith('.ADDRESS_EVIDENCE_ONLY') or os.path.lexists(destination):
        raise ValueError('require a new .ADDRESS_EVIDENCE_ONLY directory')
    blobs, report = inputs(base, prefix, pair, rebind, pdx)
    with TemporaryDirectory(dir=destination.parent) as tmp:
        stage = Path(tmp) / 'stage'
        stage.mkdir()
        for key, value in blobs.items():
            p = stage / key
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(value)
            read(p, report['payload_sha256'][key])
        (stage / 'EVIDENCE.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
        gate.publish_exclusive(stage, destination)
    return report

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for k in ('base', 'prefix', 'pair', 'rebind', 'destination'):
        p.add_argument(k, type=Path)
    p.add_argument('--pdx', type=Path)
    a = p.parse_args()
    try:
        print(json.dumps(compose(a.base, a.prefix, a.pair, a.rebind, a.destination, a.pdx), sort_keys=True, indent=2))
    except (OSError, ValueError) as exc:
        p.exit(2, f'blocked: {exc}\n')

if __name__ == '__main__':
    main()
