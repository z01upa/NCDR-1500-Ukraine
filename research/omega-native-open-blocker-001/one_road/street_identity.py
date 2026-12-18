"""Read-only provenance for one street segment; no native claims."""
import argparse
import hashlib
import json
import struct
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

PROFILE = 'fb7cf48803bdf46e1b896495904842e889693e57408d590c742b90b4c0e2ac1d'
SOURCE = 'b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52'
MP0 = 'baf288f76fb7bdcd5da2cd74ac018c1786261e8414c75b3e00301d7a04e2e688'
LEDGER = 'a7e92081cccca9fd5d9beda7cbcd5de4df51b12c43d3ee1e24cafe45c804cc89'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pin(data, expected):
    if sha(data) != expected:
        raise ValueError('source revision mismatch')
    return data


def witness(profile, source, crosswalk):
    pin(profile.read_bytes(), PROFILE)
    pin(source.read_bytes(), SOURCE)
    with zipfile.ZipFile(profile, 'r') as archive:
        pin(archive.read('Roads.NON_DRIVABLE.mp0lab'), MP0)
        rd = archive.read('Search.NON_DRIVABLE.rdlogical')
    typ, count, size = struct.unpack_from('<HII', rd, 84)
    if typ != 4 or size != len(rd) or 94 + 60 * count != size:
        raise ValueError('RD extent')
    labels = [rd[p+24:p+60].split(b'\0')[0] for p in range(94, size, 60)]
    if labels.count(b'KOSMICHNA') != 1:
        raise ValueError('ambiguous street label')
    data = json.loads(crosswalk.read_bytes())
    rows = data['records']
    pin(json.dumps(rows, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode(), LEDGER)
    if data['summary']['mp0_sha256'] != MP0 or data['summary']['source_sha256'] != SOURCE:
        raise ValueError('crosswalk bound to another profile')
    [row] = [r for r in rows if r[:2] == [34063697, 0]]
    _, _, a, b, direct, first, second, copies = row
    if [direct, first, second, copies] != [True, [40, 1266], [40, 1301],
                                          [[40, 18, [False, 1266], [False, 1301]]]]:
        raise ValueError('parcel occurrence mismatch')
    found = []
    for _, e in ET.iterparse(source):
        if e.tag == 'way' and e.attrib['id'] == '34063697':
            found.append(([int(k.attrib['ref']) for k in e.findall('nd')][:2],
                          [k.attrib['v'] for k in e.findall('tag') if k.attrib['k'] == 'name']))
        if e.tag in {'way', 'node', 'relation'}:
            e.clear()
    if found != [([a, b], ['Космічна вулиця'])]:
        raise ValueError('source label or endpoint mismatch')
    return dict(street='Космічна вулиця', rd_label='KOSMICHNA', rd_ordinal=labels.index(b'KOSMICHNA'),
                parcel_ordinal=40, s5_ordinal=18, mp0_sha256=MP0, crosswalk_records_sha256=LEDGER,
                scope='one_source_segment_same_revision_not_native_search', release='NO_GO')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('profile', 'source', 'crosswalk'):
        p.add_argument(name, type=Path)
    print(json.dumps(witness(**vars(p.parse_args())), ensure_ascii=False, sort_keys=True))
