"""NEXUS lab S5 pair compiler. Independent of route, OEM success and writer manifests."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import zlib

from readback import unpack, need
from tools.NCDR224_INDEPENDENT_VERIFIER import read


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def inventory(blob):
    fixed, plains = unpack(blob)
    graphs = [read(raw) for raw in plains]
    owners = {}
    for p, g in enumerate(graphs):
        need(0 < len(g['coordinates']) <= 4096, 'unsupported primary count')
        for i in g['nodes']:  # S4 continuations are not independently addressable
            xy = g['coordinates'][i]
            need(xy not in owners, 'ambiguous primary coordinate')
            owners[xy] = p * 4096 + i
    links = {}
    for p, g in enumerate(graphs):
        used = set()
        for i, edge in enumerate(g['edges']):
            keys = []
            for ext, j in edge['ends']:
                xy = g['secondary' if ext else 'coordinates'][j]
                need(xy in owners, 'unresolved secondary')
                key = owners[xy]
                need((key >> 12 != p) == ext, 'incorrect owner')
                if ext:
                    used.add(j)
                keys.append(key)
            a, b = keys
            need(a != b and p in (a >> 12, b >> 12), 'degenerate or foreign-only edge')
            length = edge['length_word']
            need(1 <= length <= 65535, 'unsupported lab length')
            signature = (a, b, edge['flags'] & ~0x3000, edge['opaque'], length)
            links.setdefault(tuple(sorted(keys)), []).append((p, i, signature))
        need(len(used) == len(g['secondary']), 'orphan secondary')
    need(links, 'empty graph')
    for endpoints, records in links.items():
        required = sorted({k >> 12 for k in endpoints})
        need([r[0] for r in records] == required, f'missing or ambiguous replicas {endpoints}')
        need(len({r[2][-1] for r in records}) == 1, f'conflicting lengths {endpoints}')
        need(len({r[2] for r in records}) == 1, f'conflicting orientation or attributes {endpoints}')
    return fixed, plains, graphs, links


def audit(blob):
    _, raws, graphs, links = inventory(blob)
    pairs = sum(len(v) == 2 for v in links.values())
    return dict(sha256=sha(blob), parcels=len(raws), nodes=sum(len(g['nodes']) for g in graphs),
                physical_segments=len(links), external_pairs=pairs, s5_rows=len(links)+pairs,
                scope='unique-coordinate lab S4/S5 replica consistency only', release='NO_GO')


def compile_lengths(blob, expected_sha256, plan):
    """plan maps sorted node-key pairs to integer operands, NOT metres."""
    need(sha(blob) == expected_sha256, 'revision mismatch')
    fixed, raws, graphs, links = inventory(blob)
    need(type(plan) is dict and plan, 'empty edit set')
    edited = {}
    for pair, length in plan.items():
        need(type(pair) is tuple and all(type(x) is int for x in pair) and pair in links, 'unknown pair')
        need(type(length) is int and 1 <= length <= 65535, 'unsupported lab length')
        for p, i, sig in links[pair]:
            need(length != sig[-1], 'no-op length')
            if p not in edited:
                edited[p] = bytearray(raws[p])
            struct.pack_into('<I', edited[p], graphs[p]['index'][5][0]+14*i+10, length)
    out = bytearray(blob[:114+28*len(raws)])
    for p in range(len(raws)):
        at = 130+24*p
        start, size, n = struct.unpack_from('<IHH', blob, at)
        packed = zlib.compress(edited[p], 9) if p in edited else blob[start:start+n]
        need(len(packed) <= 65535, 'compressed overflow')
        struct.pack_into('<IHH', out, at, len(out), size, len(packed))
        out.extend(packed)
    check, after, _, linked = inventory(out)
    need(check == fixed and links.keys() == linked.keys(), 'catalogue or topology drift')
    for p, raw in enumerate(after):
        need(raw == edited.get(p, raws[p]), 'unexpected parcel data')
    for pair, refs in links.items():
        for (p, i, old), (q, j, new) in zip(refs, linked[pair], strict=True):
            need((p,i,old[:-1],plan.get(pair,old[-1])) == (q,j,new[:-1],new[-1]), 'edit mismatch')
    return bytes(out)


if __name__ == '__main__':
    print(json.dumps(audit(Path(sys.argv[1]).read_bytes()), indent=2))
