"""Read-only S8 hypotheses. No Siemens activation or encoding."""
import struct
import json
import sys
import hashlib
from pathlib import Path
from collections import defaultdict, Counter
from ncdr_mac.native_container import parts, inflate

ROW = struct.Struct('<HBII')


def fields(word):
    if not 0 <= word < 2**32:
        raise ValueError('S8 word outside u32')
    d = ((word >> 8) & 255) | ((word & 192) << 2)
    return word & 3, (word >> 2) & 3, (word >> 4) & 3, word >> 16, d - 1024 if d >= 512 else d


def section(raw):
    if len(raw) < 46:
        raise ValueError('short header')
    off, n, end = struct.unpack_from('<HHH', raw, 32)
    if off < 46 or end != off + n * ROW.size or end > len(raw):
        raise ValueError('S8 extent mismatch')
    return ROW.iter_unpack(raw[off:end])


def check(rows, c):
    groups = defaultdict(list)
    for edge, flag, rd, word in rows:
        a, b, reserved, h, d = fields(word)
        c['records'] += 1
        groups[edge, rd].append((a == 3) + 2 * (b == 3))
        if reserved:
            c['bits45_set'] += 1
        if a == b == 3:
            c['both_3'] += 1
        if not 1 <= h + d <= 65535:
            c['end_outside'] += 1
        if abs(d) >= 128:
            c['long_delta'] += 1
        if (h + ((d + 128) % 256 - 128)) <= 0:
            c['signed8_nonpositive'] += 1
        if (a == 3 and b <= 1) or (b == 3 and a <= 1):
            c['single_binary'] += 1
            if h % 2 != min(a, b):
                c['anchor_mismatch'] += 1
            if d % 2:
                c['single_odd_delta'] += 1
        elif a == 2 or b == 2:
            c['includes_2'] += 1
            if d % 2:
                c['mixed_odd_delta'] += 1
        elif d % 2:
            c['other_odd_delta'] += 1
    for masks in groups.values():
        if len(masks) == 2:
            c['paired'] += 1
            if sorted(masks) != [1, 2]:
                c['pair_mismatch'] += 1
        if len(masks) > 2:
            c['larger_group'] += 1


def audit(path):
    data = path.read_bytes()
    _, rows, _, streams = parts(data)
    counts = Counter()
    for r, compressed in zip(rows, streams):
        check(section(inflate(compressed, r[5])), counts)
    return dict(name=path.name, sha256=hashlib.sha256(data).hexdigest(), parcels=len(rows),
                counts=dict(counts), native_acceptance=False)


if __name__ == '__main__':
    print(json.dumps([audit(Path(p)) for p in sys.argv[1:]], indent=2, sort_keys=True))
