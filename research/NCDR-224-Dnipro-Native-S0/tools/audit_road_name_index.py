#!/usr/bin/env python3
"""Read-only RL/IOF census through the historical bounded container reader."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()


def inspect(path, stride, iter_decoded_blocks, read_index, upper_bound=None):
    before = digest(path)
    with path.open("rb") as stream:
        index = read_index(stream)
        chunks = iter(iter_decoded_blocks(stream, index))
        offset, first = next(chunks)
        if offset != 0 or len(first) < 94:
            raise ValueError("not a known header profile")
        type_id, count = struct.unpack_from("<HI", first, 84)
        if index.logical_size_bytes != 94 + count * stride:
            raise ValueError("unexpected logical stride")
        observed = 0
        bad = 0
        maximum = -1
        tail = first[94:]

        def measure(buf):
            stop = len(buf) - len(buf) % stride
            values = (struct.unpack_from("<I", buf, i)[0] for i in range(0, stop, stride))
            maximum, bad = -1, 0
            for value in values:
                if value > maximum:
                    maximum = value
                if upper_bound is not None and value >= upper_bound:
                    bad += 1
            return maximum, bad, stop, buf[stop:]

        offset = len(first)
        for start, chunk in chunks:
            if start != offset:
                raise ValueError("noncontiguous logical data")
            offset += len(chunk)
            hi, nbad, stop, tail = measure(tail + chunk)
            observed += stop // stride
            bad += nbad
            maximum = max(hi, maximum)
        hi, nbad, stop, tail = measure(tail)
        maximum = max(hi, maximum)
        bad += nbad
        observed += stop // stride
        if tail or observed != count or offset != index.logical_size_bytes:
            raise ValueError("incomplete logical payload")
    if digest(path) != before:
        raise ValueError("original changed")
    return dict(sha256=before, records=count, stride_candidate=stride,
                first_word_max=maximum, outside_bound=bad if upper_bound is not None else None,
                type_id=type_id)


def logical_file(path, iter_decoded_blocks, read_index):
    before = digest(path)
    out = bytearray()
    with path.open("rb") as f:
        index = read_index(f)
        if not 94 <= index.logical_size_bytes <= 128 * 1024 * 1024:
            raise ValueError("unsupported logical file size")
        for pos, block in iter_decoded_blocks(f, index):
            if pos != len(out):
                raise ValueError("noncontiguous logical file")
            out.extend(block)
    if len(out) != index.logical_size_bytes or digest(path) != before:
        raise ValueError("input incomplete or original changed")
    return out, before, struct.unpack_from("<HI", out, 84)


def inspect_groups(mp0, iter_decoded_blocks, read_index):
    iof, iof_hash, (iof_type, iof_n) = logical_file(
        mp0.with_suffix(".IOF"), iter_decoded_blocks, read_index)
    il, il_hash, (il_type, il_n) = logical_file(
        mp0.with_suffix(".IL"), iter_decoded_blocks, read_index)
    if (iof_type, il_type) != (21, 20) or len(iof) != 94 + 6*iof_n:
        raise ValueError("unsupported IOF or IL layout")
    starts = {}
    pos = 94
    bad_targets = 0
    for row in range(il_n):
        if pos + 11 > len(il):
            raise ValueError("truncated IL prefix")
        starts[pos] = row
        bad_targets += struct.unpack_from("<I", il, pos)[0] >= iof_n
        end = il.find(bytes(1), pos+11)
        if end < 0:
            raise ValueError("IL record lacks terminator")
        pos = end + 1
    if pos != len(il):
        raise ValueError("IL record count does not match EOF")
    groups, mode_errors = [], 0
    for offset, flags in struct.iter_unpack("<IH", memoryview(iof)[94:]):
        mode_errors += bool(flags & 0x8000) == bool(offset)
        if offset:
            groups.append((offset, flags & 0x7fff))
    starts[len(il)] = il_n
    bad_ptr = count_errors = order_errors = 0
    for (offset, count), (following, _) in zip(groups, groups[1:] + [(len(il), 0)]):
        start, end = starts.get(offset), starts.get(following)
        bad_ptr += start is None or start == il_n
        count_errors += start is None or end is None or end - start != count
        order_errors += following <= offset
    first = groups[0][0] if groups else None
    return dict(il_records=il_n, il_targets_outside_iof=bad_targets,
                iof_pointer_groups=len(groups), iof_nonzero_pointer_alignment_errors=bad_ptr,
                iof_group_count_errors=count_errors, iof_pointer_order_errors=order_errors,
                iof_first_pointer=first, iof_mode_flag_exceptions=mode_errors,
                iof_sha256=iof_hash, il_sha256=il_hash)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--historical-checkout", type=Path, required=True)
    parser.add_argument("--with-il", action="store_true", help="Check IOF offsets/counts and IL record boundaries")
    parser.add_argument("original_mp0", type=Path, nargs="+")
    args = parser.parse_args()
    sys.path.insert(0, str(args.historical_checkout.resolve(strict=True)))
    from src.readers.ncdx_container import iter_decoded_blocks, read_index

    report = {}
    for p in args.original_mp0:
        iof = inspect(p.with_suffix(".IOF"), 6, iter_decoded_blocks, read_index)
        rl = inspect(p.with_suffix(".RL"), 61, iter_decoded_blocks, read_index, iof["records"])
        report[p.stem] = {"RL": rl, "IOF": iof}
        if args.with_il:
            report[p.stem]["IOF_to_IL"] = inspect_groups(p, iter_decoded_blocks, read_index)
    print(json.dumps({"scope": "Read-only: fixed strides and RL word0 bounds against IOF, not routing or cross-disc semantics",
                      "files": report}, indent=2))
