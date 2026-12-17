"""Find exact address claims in a pinned OSM extract; never emit road keys."""
import argparse
import hashlib
import json
from pathlib import Path
import unicodedata
import xml.etree.ElementTree as ET


def norm(s):
    return unicodedata.normalize('NFC', s).strip().casefold()


class HashStream:
    def __init__(self, stream):
        self.stream = stream
        self.hash = hashlib.sha256()

    def read(self, size):
        data = self.stream.read(size)
        self.hash.update(data)
        return data


def find(stream, pin, street, house, city=None):
    street, house = norm(street), norm(house)
    if not street or not house:
        raise ValueError('empty query')
    city = norm(city) if city is not None else None
    src = HashStream(stream)
    parse = iter(ET.iterparse(src, events=('start', 'end')))
    event, root = next(parse)
    if event != 'start' or root.tag != 'osm':
        raise ValueError('expected OSM extract')
    exact, excluded, ids = [], [], set()
    for event, obj in parse:
        if event != 'end' or obj.tag not in ('node', 'way', 'relation'):
            continue
        tags = {}
        for t in obj.findall('tag'):
            k, v = t.attrib['k'], t.attrib['v']
            if k.startswith('addr:'):
                tags.setdefault(k, []).append(v)
        if street in map(norm, tags.get('addr:street', ())) and house in map(norm, tags.get('addr:housenumber', ())):
            ident = (obj.tag, int(obj.attrib['id']))
            if ident in ids:
                raise ValueError('duplicate matching source object')
            ids.add(ident)
            version = int(obj.attrib['version']) if 'version' in obj.attrib else None
            item = dict(kind=ident[0], id=ident[1], version=version, tagged_address=tags)
            claims = tags.get('addr:city', [])
            if any(len(tags.get(key, ())) > 1 for key in ('addr:street', 'addr:housenumber', 'addr:city')):
                item['reason'] = 'duplicate-address-tag'
            elif ident[1] <= 0 or version is None or version <= 0:
                item['reason'] = 'missing-stable-source-revision'
            elif city and claims and norm(claims[0]) != city:
                item['reason'] = 'conflicting-tagged-city'
            else:
                item['city_evidence'] = 'explicit-tag' if city and claims else 'not-verified'
            (excluded if 'reason' in item else exact).append(item)
        root.remove(obj)
    if src.hash.hexdigest() != pin:
        raise ValueError('OSM source digest mismatch')
    key = lambda obj: (obj['kind'], obj['id'])
    return dict(source_sha256=pin, source_only=True,
                exact_claims=sorted(exact, key=key), excluded=sorted(excluded, key=key),
                ambiguous=len(exact)>1, automotive_access_confirmed=False)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'sha256', 'street', 'house'):
        p.add_argument(name)
    p.add_argument('--city')
    a = p.parse_args()
    with Path(a.source).open('rb') as stream:
        print(json.dumps(find(stream, a.sha256, a.street, a.house, a.city), ensure_ascii=False, sort_keys=True))


if __name__ == '__main__':
    main()
