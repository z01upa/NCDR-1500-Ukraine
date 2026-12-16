"""Create a release matrix overlay without promoting detached artifacts."""
import argparse
import json
from pathlib import Path

DETAIL = {
    'RD': 'Eleven serialized tables rebuilt twice with identical bytes; no globally supported ordinal scheme.',
    'CT': 'Eleven ZIP1 shards passed independent lookup readback; native cross-shard city dispatch unknown.',
    'CL': 'Eleven ZIP1 shards passed independent name readback; native cross-shard city dispatch unknown.',
    'RT': 'Eleven prefix trie shards validated; no native cross-page citywide search.',
    'RL': 'Eleven street-list shards validated against host keys, not native S8.',
    'PDX': '14 historical civilian library POIs round-trip in both indexes; category/city keys are laboratory only.',
}
def generate(gaps, evidence):
    if (gaps['mp0_sha256'] != evidence['base_mp0_sha256'] or
            evidence['base_staged_types'] != gaps['pinned_lab_resources'] or
            evidence['release'] != 'NO_GO' or gaps['release'] != 'NO_GO' or
            evidence['native_accepted'] or gaps['native_accepted'] or evidence['mountable'] or
            set(evidence['new_detached_types']) != set(DETAIL) or
            set(gaps['missing']) - set(DETAIL) != set(evidence['absent_even_as_payload'])):
        raise ValueError('scope mismatch: do not merge these receipts')
    return {
        'baseline': {'pinned_lab': gaps['pinned_lab_resources'], 'native': gaps['native_accepted']},
        'current': {'pinned_lab': evidence['base_staged_types'], 'native': evidence['native_accepted'],
                    'types_with_detached_material': evidence['lab_type_count_including_detached'],
                    'missing_even_from_new_detached_package': evidence['absent_even_as_payload']},
        'mp0_sha256': gaps['mp0_sha256'], 'release': 'NO_GO', 'native_gates_closed_this_cycle': 0,
        'delta_nine': {
            k: dict(section, supplemental_lab=DETAIL.get(k),
                    changed='DETACHED_LAB_ONLY' if k in DETAIL else 'UNCHANGED')
            for k, section in gaps['missing'].items()
        },
    }
if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('gaps',type=Path)
    p.add_argument('evidence',type=Path)
    a=p.parse_args()
    print(json.dumps(generate(*[json.loads(f.read_bytes()) for f in (a.gaps,a.evidence)]),sort_keys=True,indent=2))
