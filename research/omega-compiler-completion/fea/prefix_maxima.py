"""Observed regional FEA profile only; synthetic zero prefix is a separate profile."""
import struct
import sys
from pathlib import Path

def inspect(data):
    if len(data) < 404:
        raise ValueError('truncated header')
    count, plain, stored = struct.unpack_from('>III', data, 88)
    if count != 4:
        raise ValueError('expected four-level profile')
    maxima = []
    pos = 404
    for level in range(count):
        header = 100 + 76*level
        nx, ny = struct.unpack_from('>II', data, header+24)
        start, = struct.unpack_from('>I', data, header+72)
        end = start + 10*(nx*ny+1)
        if not nx or not ny or start != pos or end > len(data):
            raise ValueError('directory bounds')
        pos = end
        raw = actual = 0
        for at in range(start, end-10, 10):
            first, size, n, last = struct.unpack_from('>IIHI', data, at)
            if first != pos or not 0 <= last-first <= size or last > len(data):
                raise ValueError('storage bounds')
            if bool(n) != bool(size) or bool(size) != bool(last-first):
                raise ValueError('empty cell invariant')
            raw = max(raw,size)
            actual = max(actual,last-first)
            pos = last
        if struct.unpack_from('>IIH', data, end-10) != (pos,0,0):
            raise ValueError('terminal')
        maxima.append((raw,actual))
    if pos != len(data):
        raise ValueError('unexpected tail')
    if (plain,stored) != tuple(map(max,zip(*maxima))):
        raise ValueError('prefix maxima mismatch')
    return maxima

if __name__ == '__main__':
    for name in sys.argv[1:]:
        data = bytearray(Path(name).read_bytes())
        print(Path(name).name, inspect(data))
        for offset in (91,95,99):
            data[offset] ^= 1
            try:
                inspect(data)
            except ValueError:
                pass
            else:
                raise AssertionError('mutation accepted')
            finally:
                data[offset] ^= 1

