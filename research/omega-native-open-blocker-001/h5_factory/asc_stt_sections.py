"""Write detached ASC/STT fields, never a complete regional resource."""

import hashlib
import itertools
import struct


def city_names(cty):
    if type(cty) is not bytes or not 94 <= len(cty) <= 4 * 1024 * 1024 or not cty.startswith(b"SIEMENS\0"):
        raise ValueError("not a bounded logical CTY")
    role, n, extent = struct.unpack_from("<HII", cty, 84)
    if role != 3 or not n or extent != len(cty) or extent != 94 + 178 * n:
        raise ValueError("wrong CTY shape")
    spans = (cty[i + 34:i + 70].partition(b"\0") for i in range(94, extent, 178))
    names = []
    for name, nul, _ in spans:
        if not nul or not name or any(c < 32 for c in name):
            raise ValueError("lab CTY name needs a bounded NUL and printable bytes")
        names.append(name)
    return tuple(names)


def compile_sections(cty, *, pinned_sha256, group_sizes):
    names = city_names(cty)
    if hashlib.sha256(cty).hexdigest() != pinned_sha256:
        raise ValueError("CTY revision mismatch")
    sizes = tuple(itertools.islice(group_sizes, 65537))
    if not sizes or len(sizes) > 65536 or any(type(s) is not int or s <= 0 for s in sizes) or sum(sizes) != len(names):
        raise ValueError("explicit group sizes must partition pinned CTY")
    tags = b"".join(bytes([i & 255]) * s for i, s in enumerate(sizes))
    text = bytearray()
    previous = b""
    for name in names:
        common = 0
        while common < min(len(previous), len(name)) and previous[common] == name[common]:
            common += 1
        # Lab policy. Not the OEM's still-unknown selection rule.
        text.extend(bytes([common]) + name[common:] if 3 <= common < 32 else name)
        text.append(0)
        previous = name
    return tags, bytes(text), b"".join(i.to_bytes(2, "little") for i in range(len(sizes)))


def verify_sections(cty, *, pinned_sha256, group_sizes, tags, text, ordinals):
    want = city_names(cty)
    if hashlib.sha256(cty).hexdigest() != pinned_sha256 or len(tags) != len(want) or not text.endswith(b"\0") or len(ordinals) % 2:
        raise ValueError("bad revision or extents")
    previous = b""
    words = text[:-1].split(b"\0")
    if len(words) != len(want):
        raise ValueError("wrong ASC row count")
    for i, (entry, expected) in enumerate(zip(words, want, strict=True)):
        if not entry:
            raise ValueError("empty ASC row")
        prefix = entry[0]
        if prefix < 32:
            if prefix == 0 or prefix > len(previous):
                raise ValueError("invalid ASC prefix")
            value = previous[:prefix] + entry[1:]
        else:
            value = entry
        if value != expected:
            raise ValueError(f"wrong CTY label at ordinal {i}")
        previous = value
    seen = [int.from_bytes(ordinals[p:p + 2], "little") for p in range(0, len(ordinals), 2)]
    runs = [(v, sum(1 for _ in items)) for v, items in itertools.groupby(tags)]
    if seen != list(range(len(runs))):
        raise ValueError("wrong STT ordinals")
    if runs != [(i & 255, n) for i, n in enumerate(group_sizes)]:
        raise ValueError("wrong ASC group link")
    return {"scope": "DETACHED_FIELDS_NO_GO", "city_rows": len(want), "groups": len(runs), "native_accepted": False}
