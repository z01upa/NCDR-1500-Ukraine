"""H6 author-side derivation. No OEM regional values or stock media are emitted."""
from struct import pack, unpack_from

# Logical records, not the independent physical ZIP1 envelope.
FIXED = {"CT": (20, 14), "CL": (19, 44), "RL": (21, 61),
         "RD": (4, 60), "CTY": (3, 178)}
MARKERS = {"RT": 22, "PDX": 26}
CORPUS = "H6 eight regional originals: logical header and record boundaries"


def logical_fields(resource, logical):
    """Return corrected lab bytes and exact field provenance. Require verified profile upstream."""
    if type(logical) is not bytes or not 94 <= len(logical) <= 4 * 1024 * 1024:
        raise ValueError("missing bounded logical resource")
    existing = unpack_from("<HII", logical, 84)
    if resource in FIXED:
        marker, width = FIXED[resource]
        count, tail = divmod(len(logical) - 94, width)
        if tail or not count:
            raise ValueError(f"{resource}: incomplete record body")
        expected = marker, count, len(logical)
        count_source = f"(logical length - 94) / record width {width}"
        size_source = "complete logical byte length, including header"
    elif resource in MARKERS:
        expected = (MARKERS[resource], 0, len(logical) if resource == "RT" else 0)
        count_source = "fixed zero in checked originals, not a row-count calculation"
        size_source = ("complete logical byte length, including header" if resource == "RT"
                       else "fixed zero in checked originals; PDX directories carry extents separately")
    else:
        raise ValueError(f"{resource}: no reviewed derivation")
    if existing[:2] != expected[:2] or (existing[2] != expected[2] and
                                        not (resource == "RL" and existing[2] == 0)):
        raise ValueError(f"{resource}: unexpected prior header fields")
    out = bytearray(logical)
    out[84:94] = pack("<HII", *expected)
    fields = [{"offset": offset, "width": width, "value": value, "derivation": source,
               "basis": CORPUS}
              for offset, width, value, source in zip(
                  (84, 86, 90), (2, 4, 4), expected,
                  ("type-specific structural discriminator", count_source, size_source), strict=True)]
    if resource == "CTY":
        for i in range(expected[1]):
            row = 94 + i * 178
            old = unpack_from("<I", logical, row)[0]
            if old not in (0, i):
                raise ValueError("CTY: unexpected prior ordinal")
            out[row:row+4] = pack("<I", i)
            fields.append({"offset": row, "width": 4, "value": i,
                           "derivation": "zero-based ordinal of this authored CTY row",
                           "basis": "H6 original CTY row ordinals; does not resolve CNY"})
    return bytes(out), fields


def abc_fragments(entries, *, trailing_byte):
    """Build only proven ABC spans from explicit authored bytes, not an ordering rule."""
    if type(entries) is not bytes or not 1 <= len(entries) <= 254 or (
        0 in entries or len(set(entries)) != len(entries)
    ):
        raise ValueError("expected explicit ordered unique nonzero composer bytes")
    if type(trailing_byte) is not int or not 1 <= trailing_byte <= 255 or trailing_byte in entries:
        raise ValueError("expected explicit distinct trailing byte")
    body = entries + bytes((trailing_byte,))
    return pack("<HII", 28, len(body), len(body)), body
