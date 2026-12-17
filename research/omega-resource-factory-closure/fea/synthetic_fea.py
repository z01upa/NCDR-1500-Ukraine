"""Synthetic FEA control only. 100-byte prefix, reserved fields, masks, scales
and feature selection are fixture choices, not a specification for a real map.
Run with the writer-convergence fea directory on PYTHONPATH. Never deploy.
"""
import hashlib
import struct
import zlib
from cell_storage import Cell
from fea_records import Feature, encode
from level_frame import emit_level


def source(level, index):
    if index == 1:
        return ()
    u, v = 16 * (index % 2), 16 * (index // 2)
    pts = ((u+1, v+2), (u+12, v+10), (u+6, v+3))
    line = Feature(20+level, 0, 0, pts[0], 0, f'L{level}C{index}'.encode(), pts)
    if index == 3 and level:
        return line, Feature(195, 7, 0, (0, 0), 0, b'P', (pts[1],)*2)
    return (line,)


def build():
    out = bytearray(404)
    for level in range(4):
        struct.pack_into('>19i', out, 100+76*level, 0,0,32,32,16,16,2,2,0,1,
                         level+1,0,0,0,0,0,0,0,len(out))
        cells = []
        for i in range(4):
            rows = source(level, i)
            cells.append(Cell(b''.join(map(encode, rows)), len(rows)))
        out += emit_level(cells, len(out), level, (0,0,16,16,2,2))
    return bytes(out)


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def read_plain(buf, expected):
    pos = 0
    for feature in expected:
        check(len(buf)-pos >= 17, 'short record')
        head = struct.unpack_from('>BBHiiiB', buf, pos)
        check(head == (feature.kind,feature.flags,feature.subtype,
                       len(feature.points),*feature.anchor,feature.mask), 'record header')
        pos += 17
        label = feature.label + b'\0'
        check(buf[pos:pos+len(label)] == label, 'label')
        pos += len(label)
        for j, point in enumerate(feature.points):
            absolute = j == 0 or head[0] == 195
            width = 8 if absolute else 4
            check(len(buf)-pos >= width, 'short vertex')
            x,y = struct.unpack_from('>ii' if absolute else '>hh',buf,pos)
            actual = (x,y) if absolute else (prev[0]+x,prev[1]+y)
            check(actual == point, 'vertex')
            prev = actual
            pos += width
    check(pos == len(buf), 'tail in cell')


def verify(data):
    """Independent fixture reader: no calls to the writer's decoding helpers."""
    check(404 <= len(data) <= 65536 and data[:100] == bytes(100), 'prefix or size')
    start, total = 404, 0
    for lev in range(4):
        header = struct.unpack_from('>19i',data,100+76*lev)
        check(header == (0,0,32,32,16,16,2,2,0,1,lev+1,*([0]*7),start), 'descriptor')
        check(start+50 <= len(data), 'directory')
        rows = tuple(struct.iter_unpack('>IIH',data[start:start+50]))
        check(rows[0][0] == start+50 and rows[-1][1:] == (0,0), 'level bounds')
        for i,(a,n,count) in enumerate(rows[:-1]):
            b = rows[i+1][0]
            expected = source(lev,i)
            check(a <= b <= len(data) and n <= 4096, 'extent')
            check(count == len(expected) and bool(count) == bool(n) == (b>a), 'count')
            plain = data[a:b]
            if b-a != n:
                stream = zlib.decompressobj()
                try:
                    plain = stream.decompress(plain,n+1)
                except zlib.error as e:
                    raise ValueError('stream') from e
                check(stream.eof and not stream.unused_data and len(plain)==n, 'stream extent')
            read_plain(plain,expected)
            total += count
        start = rows[-1][0]
    check(start == len(data), 'file tail')
    return dict(levels=4,cells=16,records=total,bytes=len(data),
                sha256=hashlib.sha256(data).hexdigest(),scope='SYNTHETIC_NO_GO')


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output')
    args = parser.parse_args()
    data = build()
    report = verify(data)
    with open(args.output,'xb') as f:
        f.write(data)
    print(report)
