"""Host-only exact/prefix lookup derived from independently verified detached shards."""
import bisect, hashlib, json, sys
from pathlib import Path

import multipage as mp
from partial import FILES, SCHEMA, load_zip_reader, sha

def load(directory, receipt, reader):
    claim = json.loads(receipt.read_bytes())
    p = directory / 'index.json'
    if sha(p) != claim['index_sha256']:
        raise ValueError('provenance index hash mismatch')
    raw = json.loads(p.read_bytes())
    batches = [dict() for _ in raw['parts']]
    for k, (part, i, source) in raw['index'].items():
        if len(source) != 1 or str(int(part)) != part or not 0 <= int(part) < len(batches) or i in batches[int(part)]:
            raise ValueError('unexpected collision or physical identifier')
        batches[int(part)][i] = k
    result = {}
    decode = load_zip_reader(reader)
    for ix, rows in enumerate(batches):
        physical = {k: (directory / str(ix) / f).read_bytes() for k, f in FILES.items()}
        if {k: hashlib.sha256(data).hexdigest() for k, data in physical.items()} != raw['parts'][ix]:
            raise ValueError('physical shard hash mismatch')
        spec = dict(schema=SCHEMA, cities=[dict(id=0, label='KHARKIV', roads=[
            dict(id=i,label=k) for i,k in sorted(rows.items())])])
        for r in mp.verify(physical, spec, decode)['cities'][0]['roads']:
            key = r['label']
            if key in result:
                raise ValueError('duplicate across shards')
            result[key] = dict(shard=ix, id=r['id'], source=raw['index'][key][2])
    if len(result) != claim['keys']:
        raise ValueError('index count mismatch')
    return Lookup(result)

class Lookup:
    def __init__(self, rows):
        self.rows = rows
        self.keys = sorted(rows)
    def exact(self, key):
        return self.rows.get(key)
    def prefix(self, prefix):
        offset = bisect.bisect_left(self.keys, prefix)
        while offset < len(self.keys) and self.keys[offset].startswith(prefix):
            key = self.keys[offset]
            yield key, self.rows[key]
            offset += 1

def check(db):
    comparisons = cross_shard = 0
    for k in db.keys:
        exact = db.exact(k)
        assert exact is not None
        pairs = list(db.prefix(k))
        assert pairs == [(q, db.rows[q]) for q in db.keys if q.startswith(k)]
        assert pairs[0] == (k, exact)
        for q, longer in pairs[1:]:
            assert db.exact(q) == longer and longer['shard'] != exact['shard']
            cross_shard += 1
        comparisons += 1
    assert db.exact('~UNKNOWN~') is None and list(db.prefix('~UNKNOWN~')) == []
    assert list(db.prefix('')) == list(sorted(db.rows.items()))
    return dict(exact_queries=comparisons, prefix_queries=comparisons,
                strict_prefix_pairs_across_shards=cross_shard,
                no_match_and_full_index_control=True, native_search=False,
                activation=False, release='NO_GO')

if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    print(json.dumps(check(load(*map(Path,sys.argv[1:]))),indent=2))
