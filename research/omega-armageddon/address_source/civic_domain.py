"""Audit direct source addresses against pinned RD street-name claims, without selecting edges."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import unicodedata
from xml.etree import ElementTree as ET


def norm(s):
    return unicodedata.normalize('NFC', s).strip().casefold()


class HashedReader:
    def __init__(self, stream):
        self.stream, self.digest = stream, sha256()

    def read(self, size):
        data = self.stream.read(size)
        self.digest.update(data)
        return data


def canonical_rows(rows):
    return json.dumps(rows, ensure_ascii=True, sort_keys=True, separators=(',', ':')).encode()


def audit(stream, ledger_bytes, pins):
    if set(pins) != {'source', 'ledger', 'rd', 'mp0'}:
        raise ValueError('need independent source, ledger, RD and MP0 pins')
    if sha256(ledger_bytes).hexdigest() != pins['ledger']:
        raise ValueError('wrong street bridge bytes')
    ledger = json.loads(ledger_bytes)
    summary, rows = ledger['summary'], ledger['rows']
    for k in ('source', 'rd', 'mp0'):
        if summary[k + '_sha256'] != pins[k]:
            raise ValueError('bridge revision mismatch: ' + k)
    if summary['private_rows_sha256'] != sha256(canonical_rows(rows)).hexdigest():
        raise ValueError('wrong street bridge row digest')

    way_domain = defaultdict(set)
    seen_edges, seen_rd = set(), set()
    for ordinal, records in rows:
        if type(ordinal) is not int or ordinal < 0 or ordinal in seen_rd:
            raise ValueError('non-unique RD ordinal')
        seen_rd.add(ordinal)
        for record in records:
            way, segment = record[:2]
            if (way, segment) in seen_edges:
                raise ValueError('non-unique source road occurrence')
            seen_edges.add((way, segment))
            way_domain[way].add(ordinal)
    if (len(seen_edges), len(seen_rd)) != (summary['prior_street_claims'], summary['rd_street_ordinals']):
        raise ValueError('wrong street bridge counts')

    names = defaultdict(set)
    found_ways, seen_claims = set(), set()
    claims = Counter()
    excluded = Counter()
    digest_input = HashedReader(stream)
    parser = iter(ET.iterparse(digest_input, events=('start', 'end')))
    event, root = next(parser, (None, None))
    if event != 'start' or root.tag != 'osm':
        raise ValueError('expected OSM extract')
    for event, elem in parser:
        if event != 'end' or elem.tag not in ('node', 'way', 'relation'):
            continue
        ident = int(elem.attrib['id'])
        tags = defaultdict(list)
        for tag in elem.findall('tag'):
            k = tag.attrib['k']
            if k in ('addr:street', 'addr:housenumber', 'addr:city', 'addr:place', 'name'):
                tags[k].append(norm(tag.attrib['v']))
        if elem.tag == 'way' and ident in way_domain:
            if ident in found_ways:
                raise ValueError('duplicate source road way')
            found_ways.add(ident)
            if len(tags['name']) == 1 and tags['name'][0]:
                names[tags['name'][0]].update(way_domain[ident])
        if tags['addr:housenumber']:
            key = (elem.tag, ident)
            if key in seen_claims:
                raise ValueError('duplicate address claim')
            seen_claims.add(key)
            primary = ('addr:street', 'addr:housenumber', 'addr:city', 'addr:place')
            if any(len(tags[k]) > 1 for k in primary):
                excluded['duplicate_tag'] += 1
            elif not tags['addr:street'] or not tags['addr:street'][0]:
                excluded['no_explicit_street'] += 1
            elif not tags['addr:housenumber'][0] or ident <= 0 or int(elem.get('version') or 0) <= 0:
                excluded['missing_number_or_stable_revision'] += 1
            else:
                city = (tags['addr:city'] or [''])[0]
                claims[tags['addr:street'][0], tags['addr:housenumber'][0], city] += 1
        root.remove(elem)
    if digest_input.digest.hexdigest() != pins['source']:
        raise ValueError('wrong source digest')
    if found_ways != set(way_domain):
        raise ValueError('bridge references absent source road ways')
    coverage = Counter()
    for (street, _, city), count in claims.items():
        candidates = len(names.get(street, ()))
        status = 'none' if not candidates else 'one' if candidates == 1 else 'multiple'
        coverage['claim_objects_exact_rd_' + status] += count
        coverage['claim_groups_exact_rd_' + status] += 1
        coverage['objects_without_tagged_city'] += count * (not city)
        coverage['groups_with_multiple_source_objects'] += count > 1
    return dict(schema='civic-exact-street-domain-v1', pins=pins, source_address_objects=len(seen_claims),
                exact_groups=len(claims), exclusion_counts=dict(excluded), coverage=dict(coverage),
                exact_name_candidates_only=True, administrative_containment_verified=False,
                automotive_edge_selected=False, s8_emitted=False, native_accepted=False, release='NO_GO')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    for arg in ('source', 'street_bridge', 'reviewed_pins'):
        cli.add_argument(arg, type=Path)
    args = cli.parse_args()
    try:
        with args.source.open('rb') as stream:
            print(json.dumps(audit(stream, args.street_bridge.read_bytes(),
                                   json.loads(args.reviewed_pins.read_bytes())), sort_keys=True, indent=2))
    except (ValueError, KeyError, ET.ParseError, OSError) as exc:
        sys.exit(str(exc))
