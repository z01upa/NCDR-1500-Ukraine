"""Bind source WGS84 lengths to exact physical S5 copies. Never writes native values."""
import argparse
from hashlib import sha256
import json
from math import isfinite
from pathlib import Path
from sys import stderr, path
from xml.etree import ElementTree as ET

if __package__:
    from .audit import inverse_function
else:
    path.insert(0,str(Path(__file__).resolve().parent))
    from audit import inverse_function


def canon(value):
    return json.dumps(value,sort_keys=True,ensure_ascii=True,separators=(',',':')).encode()


def metric_rows(source, mp0, crosswalk, pins, distance):
    payloads = dict(source=source, mp0=mp0, crosswalk=crosswalk)
    if set(pins) != set(payloads) or pins != {k:sha256(v).hexdigest() for k,v in payloads.items()}:
        raise ValueError('independent input pins differ')
    ledger = json.loads(crosswalk)
    summary, records = ledger['summary'], ledger['records']
    if (summary['schema'] != 'mp0-physical-crosswalk-v1'
            or summary['source_sha256'] != pins['source']
            or summary['mp0_sha256'] != pins['mp0']
            or summary['records_sha256'] != sha256(canon(records)).hexdigest()
            or summary['logical_edges'] != len(records) or not records):
        raise ValueError('crosswalk revision or records differ')
    tree = ET.fromstring(source)
    if tree.tag != 'osm':
        raise ValueError('expected pinned OSM')
    node_ids = {n for row in records for n in row[2:4]}
    way_ids = {row[0] for row in records}
    nodes, ways = {}, {}
    for element in tree:
        if element.tag == 'node' and int(element.attrib['id']) in node_ids:
            n = int(element.attrib['id'])
            point = tuple(float(element.attrib[k]) for k in ('lat','lon'))
            if (n in nodes or not all(isfinite(x) for x in point)
                    or abs(point[0]) > 90 or abs(point[1]) > 180):
                raise ValueError('invalid or duplicate source node')
            nodes[n] = point
        elif element.tag == 'way' and int(element.attrib['id']) in way_ids:
            w = int(element.attrib['id'])
            if w in ways:
                raise ValueError('duplicate source way')
            ways[w] = [int(x.attrib['ref']) for x in element.findall('nd')]
    if set(nodes)!=node_ids or set(ways)!=way_ids:
        raise ValueError('missing source identities')
    rows, edges, physical, lengths = [], set(), set(), []
    for w,segment,a,b,forward,head_a,head_b,copies in records:
        if (type(segment) is not int or segment<0 or (w,segment) in edges
                or ways[w][segment:segment+2] != [a,b]
                or type(forward) is not bool or head_a==head_b or len(copies) not in (1,2)):
            raise ValueError('source occurrence or crosswalk row mismatch')
        edges.add((w,segment))
        length = distance(nodes[a],nodes[b])
        if type(length) is not int or length <= 0:
            raise ValueError('nonphysical or unresolved source length')
        lengths.append(length)
        for parcel,slot,_,_ in copies:
            key = parcel,slot
            if any(type(v) is not int or v<0 for v in key) or key in physical:
                raise ValueError('non-unique physical S5 copy')
            physical.add(key)
            rows.append([parcel,slot,w,segment,a,b,length])
    if len(rows)!=summary['physical_s5'] or len(rows)-len(lengths)!=summary['reciprocal_pairs']:
        raise ValueError('physical coverage count mismatch')
    rows.sort()
    return dict(schema='source-s5-length-ledger-v1', inputs=pins, method='WGS84_PROJ_KARNEY_MM',
                source_edges=len(lengths), physical_copies=len(rows),
                minimum_mm=min(lengths), maximum_mm=max(lengths), total_logical_mm=sum(lengths),
                local_rows_sha256=sha256(canon(rows)).hexdigest(),
                native_units_verified=False,native_serialized=False,release='NO_GO'),rows


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('source','mp0','crosswalk','reviewed_pins'):
        p.add_argument(key,type=Path)
    p.add_argument('--library',default='libproj.so.25')
    p.add_argument('--private-ledger',type=Path,help="optional source/private records; do not publish")
    a=p.parse_args()
    try:
        report,rows=metric_rows(*(x.read_bytes() for x in (a.source,a.mp0,a.crosswalk)),
                                json.loads(a.reviewed_pins.read_bytes()),inverse_function(a.library))
        if a.private_ledger:
            with a.private_ledger.open('xb') as f:
                f.write(canon(dict(summary=report,rows=rows))+b'\n')
        print(json.dumps(report,indent=2,sort_keys=True))
    except (ValueError,KeyError,OSError,ET.ParseError) as e:
        print('BLOCKED:',e,file=stderr)
        raise SystemExit(2)
