"""Portable OSM XML to geometry-only MP0 laboratory output. No donor bytes."""
import argparse
from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import osm_lab

NAME = 'Region.NON_DRIVABLE_FIXTURE.mp0lab'
RECEIPT = 'LAB_REVISION.json'

def run(source, folder, verify=False, *, lab_long_s4=False, lab_coincident_s0=False):
    raw = source.read_bytes()
    path = folder / NAME
    if not verify:
        blob, expected = osm_lab.run(None, raw, budget=8000, lab_long_s4=lab_long_s4, lab_coincident_s0=lab_coincident_s0)
        folder.mkdir()
        with path.open('xb') as out:
            out.write(blob)
    if folder.is_symlink() or path.is_symlink():
        raise ValueError('symlink output')
    decoded, receipt = osm_lab.run(None, raw, verify_file=path, budget=8000, lab_long_s4=lab_long_s4, lab_coincident_s0=lab_coincident_s0)
    if not verify and (blob != decoded or expected != receipt):
        raise ValueError('readback drift')
    receipt.update(not_emitted=['CT','CL','RD','CTY','RT','RL','IOF','IL','FEA','PDX','ZONE.CFG'],
                   city_profile_947b=False, native_accepted=False)
    payload = json.dumps(receipt, sort_keys=True, indent=2).encode()+b'\n'
    stamp = folder / RECEIPT
    if not verify:
        with stamp.open('xb') as out:
            out.write(payload)
    if stamp.is_symlink() or stamp.read_bytes() != payload or set(folder.iterdir()) != {path,stamp}:
        raise ValueError('inventory or receipt mismatch')
    return receipt['artifact']

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('source', type=Path)
    p.add_argument('folder', type=Path)
    p.add_argument('--verify', action='store_true')
    p.add_argument('--release', action='store_true')
    p.add_argument('--lab-long-s4', action='store_true', help='opt in to 5–7 arms, geometry only')
    p.add_argument('--lab-coincident-keys', action='store_true', help='local distinct head keys at equal XY; requires --lab-long-s4')
    a = p.parse_args()
    try:
        print(json.dumps(run(a.source, a.folder, a.verify or a.release, lab_long_s4=a.lab_long_s4, lab_coincident_s0=a.lab_coincident_keys), sort_keys=True))
    except Exception as exc:
        print('BLOCKED:',exc,file=sys.stderr)
        sys.exit(2)
    print('NO_GO: geometry only, no navigation or media acceptance')
    sys.exit(3 if a.release else 0)
