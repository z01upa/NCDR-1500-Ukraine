"""Verify c2eb3cc7's pinned extended control without mistaking it for city FEA."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

OLD = {'MP0', 'CTY', 'ZONE.CFG'}
CITY = OLD | {'CT', 'CL', 'RT', 'RL', 'RD'}
ALL = CITY | {'IOF', 'IL', 'FEA', 'PDX'}
FEA = '2e29fa34a86d2cd794cc8a66a44e130cf62ebeff7f592b12dc3680758eed803f'
PINS = {
    'factory/clean_build.py': '56a5a360c3c69abf6489c3794ea3d03b7406536aac77a245991a5c19979ea2af',
    'factory/CLEAN-EXTENDED.json': 'eac7de4389a742119c9ff6ce744574ab0de461e7e1129a3ef5585277c84ac928',
    'fea/EXTENDED.json': '19d9967eab8e127c0c8d91eab966b6dafbd438e0c191a7b82b62605ac53e05b5',
}

BASIS = {
    'legacy_receipt': '61aa98d166bfbd8f2af3417f381f679dfafefd8213e8414ec63b632979110ee0',
    'structural_receipt': 'fabbaeb0f35fab015d4872b8e548f4d44fe1fc13ce0cd9f66333b165b271c388',
    'autonomous_v2_unchanged_sha256': 'ff2fa13b2e7bebb18568c7d73b083679c6b9e3a27e9e7bef17f0577f9df08917',
}

OPEN = {'FEA': {'MP0','RD'}, 'PDX': {'CTY'}, 'IOF': {'RD','S8','IL','MP0'},
        'IL': {'RD','TYP','IOF','S8','MP0'}}

def evidence(m):
    basis = m['verification_basis']
    for key, expected in BASIS.items():
        require(basis[key] == expected, 'changed baseline: ' + key)
    require(basis['closure_input_zips']['VALIDATOR_V2'] ==
            BASIS['autonomous_v2_unchanged_sha256'], 'changed validator origin')
    for name, row in m['resources'].items():
        require(row['s8_iof_il_link_verified'] is False, name + ':unproved linkage')
        require(row['within_address_channel'] is (name in CITY - {'ZONE.CFG','MP0'}),
                name + ':address scope')
        expected = ('two_equal_pinned_builds_not_source_recompile'
                    if name in CITY else 'not_applicable')
        require(row['staging_replay'] == expected, name + ':staging scope')
        if name in OPEN:
            deps = row['dependencies']
            require(type(deps) is list and all(isinstance(d,str) for d in deps) and
                    len(deps) == len(OPEN[name]) and set(deps) == OPEN[name],
                    name + ':dependencies')
            for field in ('remaining_blocker', 'acceptance_test'):
                require(isinstance(row[field],str) and row[field].strip(), name + ':' + field)

def require(cond, reason):
    if not cond:
        raise ValueError(reason)

def unique(items):
    require(len(items) == len(dict(items)), 'duplicate JSON field')
    return dict(items)

def matrix(m):
    rows = m['resources']
    require(set(rows) == ALL, 'resource set changed')
    for gate, expected, summary in [('old_strict', OLD, 'original_strict'),
                                    ('new_structural', CITY, 'structural_dev'),
                                    ('native_accepted', set(), 'native'),
                                    ('full_compile_verified', set(), None)]:
        for name, row in rows.items():
            require(row[gate] is (name in expected), name + ':' + gate)
        if summary:
            require(type(m[summary]) is int and m[summary] == len(expected), summary)
    require(m['release'] == 'NO_GO' and m['full_city_compile_verified'] is False
            and m['address_to_road'] is False, 'premature promotion')
    require(m['verification_basis']['extended_fea_sha256'] == FEA and
            '51-feature' in m['build_proof'] and '15-feature' not in m['build_proof'],
            'stale synthetic build proof')

def pin(path, wanted):
    require(hashlib.sha256(path.read_bytes()).hexdigest() == wanted, str(path))

def check(root, m, rebuild=False):
    matrix(m)
    evidence(m)
    for name, digest in PINS.items():
        pin(root / name, digest)
    proof = json.loads((root/'factory/CLEAN-EXTENDED.json').read_bytes())
    profile = json.loads((root/'fea/EXTENDED.json').read_bytes())
    for name, digest in proof['sources'].items():
        pin(root/'fea'/name, digest)
    require(proof['sha256'] == profile['sha256'] == FEA, 'control mismatch')
    require(proof['geometry_compared'] is True and proof['scope'] == 'SYNTHETIC_NO_GO',
            'scope or geometry check changed')
    for field, total in proof['totals'].items():
        require(sum(level[field] for level in profile['levels']) == total, field)
    if rebuild:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)/'built'
            raw = subprocess.check_output([sys.executable, '-I', '-S', '-B',
                str(root/'factory/clean_build.py'), str(root/'fea'), str(out)], timeout=120)
            pin(out/'synthetic.fea', FEA)
            fresh = json.loads(raw, object_pairs_hook=unique)
            for row in [fresh, proof]:
                for key in ['python', 'zlib']:
                    row.pop(key)
            require(fresh == proof, 'changed build evidence')

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('prior', type=Path)
    p.add_argument('matrix', type=Path)
    p.add_argument('--rebuild', action='store_true', help='Only after a change requiring fresh synthesis')
    a = p.parse_args()
    check(a.prior, json.loads(a.matrix.read_bytes(), object_pairs_hook=unique), a.rebuild)
    print('PASS', 'fresh synthetic compilation' if a.rebuild else 'pinned synthetic evidence only',
          '| matrix 3/8/0 | NO_GO')
