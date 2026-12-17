"""FEA structural cell payload validator and synthetic container fixture writer."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import zlib

from fea_directory import check, directory

HEADER = struct.Struct(">BBHiiiB")


def scan_cell(buf, check_coordinates=False):
    """Count by record extent to EOF, without using the directory count."""
    pos = 0
    count = 0
    while pos < len(buf):
        if len(buf) - pos < HEADER.size:
            raise ValueError("partial feature header")
        kind, _, _, points, _, _, _ = HEADER.unpack_from(buf, pos)
        if points < 2:
            raise ValueError("invalid point count")
        pos += HEADER.size
        label_end = buf.find(b"\x00", pos, min(pos + 35, len(buf)))
        pos = pos + 35 if label_end < 0 else label_end + 1
        start = pos
        pos += points * (8 if kind == 195 else 4) + (0 if kind == 195 else 4)
        if pos > len(buf):
            raise ValueError("feature extends past payload")
        if check_coordinates and kind != 195:
            x, y = struct.unpack_from(">ii", buf, start)
            for dx, dy in struct.iter_unpack(">hh", memoryview(buf)[start+8:pos]):
                x += dx
                y += dy
                if not (-2**31 <= x < 2**31 and -2**31 <= y < 2**31):
                    raise ValueError("delta coordinate overflow")
        count += 1
    return count


def validate(data):
    levels = check(data)
    for level in levels:
        i = level["level"]
        start, = struct.unpack_from(">I", data, 172 + i*76)
        observed = Counter()
        for off in range(start, start + level["slots"] * 10, 10):
            a, size, declared, b = struct.unpack_from(">IIHI", data, off)
            if not size:
                continue
            try:
                buf = data[a:b] if b-a == size else zlib.decompress(data[a:b])
                actual = scan_cell(buf, check_coordinates=True)
                if declared != actual:
                    raise ValueError(f"record count {declared} != {actual}")
            except ValueError as e:
                raise ValueError(f"level {i} cell {(off-start)//10}: {e}") from e
            observed["counted_cells"] += 1
            observed["counted_records"] += actual
        level.update(observed)
    return levels


def fixture():
    """Minimal synthetic structural fixture; opaque header bytes are not OEM metadata."""
    header = bytearray(404)
    struct.pack_into(">I", header, 88, 4)
    body = bytearray()
    for i in range(4):
        struct.pack_into(">8i", header, 100+i*76, 0, 0, 100, 100, 100, 100, 1, 1)
        start = len(header) + len(body)
        struct.pack_into(">I", header, 172+i*76, start)
        # A synthetic polyline with two absolute coordinates (record kind 195).
        raw = HEADER.pack(195, 0, 0, 2, 10, 10, 0) + b"TEST\0" + struct.pack(">4i", 10,10,20,30)
        stored = zlib.compress(raw) if i % 2 else raw
        body += directory(start, [(len(stored), len(raw), 1)]) + stored
    return bytes(header + body)


def controls():
    original = fixture()
    assert len(validate(original)) == 4
    mutants = []
    changed = bytearray(original)
    struct.pack_into(">H", changed, 412, 2)
    mutants.append(("directory overcount", bytes(changed)))
    changed = bytearray(original)
    struct.pack_into(">i", changed, 428, 3)
    mutants.append(("point overspan", bytes(changed)))
    changed = bytearray(original)
    struct.pack_into(">i", changed, 428, 1)
    mutants.append(("point undercount", bytes(changed)))
    for name, candidate in mutants:
        try:
            validate(candidate)
        except ValueError:
            continue
        raise AssertionError(name)
    two = original[424:462]*2
    assert scan_cell(two) == 2
    overflow = HEADER.pack(1, 0, 0, 2, 0, 0, 0) + b"\0" + struct.pack(">iihh", 2**31-1, 0, 1, 0)
    try:
        scan_cell(overflow, check_coordinates=True)
    except ValueError:
        pass
    else:
        raise AssertionError("delta coordinate overflow")
    return {"negative_rejections":[name for name,_ in mutants] + ["delta coordinate overflow"],
            "fixture_sha256": hashlib.sha256(original).hexdigest()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("originals", nargs="*", type=Path)
    args = parser.parse_args()
    results = {"controls": controls(), "stock": [], "native_acceptance": False}
    for path in args.originals:
        data = path.read_bytes()
        results["stock"].append({"sha256":hashlib.sha256(data).hexdigest(),
                                 "levels":validate(data)})
    print(json.dumps(results, indent=2))
