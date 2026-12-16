"""Encode the observed four-slot scale subtable. Not a city scale policy."""
from pathlib import Path
from struct import pack, unpack_from
import sys


def encode(levels):
    carry = [0]*4
    last = 0
    for level in levels:
        n = len(level)
        if not 1 <= n <= 4:
            raise ValueError("scale count")
        for value in level:
            if type(value) is not int or not last < value < 2**32:
                raise ValueError("scale order")
            last = value
        carry[:n] = level
        yield pack(">5I", n, *carry)


def verify(data):
    if len(data) < 404 or unpack_from(">I", data, 88)[0] != 4:
        raise ValueError("not the four-level control")
    offsets = [136+76*i for i in range(4)]
    levels = []
    for p in offsets:
        n, *slots = unpack_from(">5I", data, p)
        if not 1 <= n <= 4:
            raise ValueError("bad active count")
        levels.append(slots[:n])
    for p, expected in zip(offsets, encode(levels)):
        if data[p:p+20] != expected:
            raise ValueError("unmatched inactive scale")
    return levels


if __name__ == "__main__":
    for filename in sys.argv[1:]:
        with open(filename, "rb") as stream:
            data = stream.read(404)
        levels = verify(data)
        if list(map(len, levels)) != [4,3,2,4]:
            raise ValueError("outside control scope")
        rejected = 0
        for pos in [136+76+16,136+152+12,136+152+16]:
            changed = bytearray(data)
            changed[pos:pos+4] = bytes(4)
            try:
                verify(changed)
            except ValueError:
                rejected += 1
        if rejected != 3:
            raise ValueError("zero padding not discriminated")
        print(Path(filename).stem, "active", sum(map(len, levels)), "zero-fill controls rejected", rejected)
