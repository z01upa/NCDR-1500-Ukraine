"""Read-only rebinding for exact private decoded fixtures; not a route or an admission policy."""
from hashlib import sha256
from struct import Struct

DIRECTORY = Struct("<" + "HH" * 11)
S4_BYTES = 10
S5_BYTES = 14
S7_BYTES = 7
S8_BYTES = 11


def require(test, message):
    if not test:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def unpack_page(page):
    """Independent bounded reader of the eleven wire sections in a decoded fixture."""
    require(type(page) is bytes and 46 <= len(page) <= 65535, "decoded fixture extent is invalid")
    pairs = list(zip(*[iter(DIRECTORY.unpack_from(page))] * 2, strict=True))
    offsets = [start for start, count in pairs] + [len(page)]
    require(offsets[0] == 46 and offsets == sorted(offsets), "decoded section offsets are invalid")
    body = [page[start:end] for start, end in zip(offsets, offsets[1:])]
    counts = [count for _, count in pairs]
    require(all(bool(count) == bool(b) for count, b in zip(counts, body, strict=True)),
            "decoded section rows and byte extents disagree")
    return counts, body


def address_binding(baseline, authored):
    """Consume actual S8 bytes and show which exact unchanged physical prefix they extend."""
    n, a = unpack_page(baseline)
    m, b = unpack_page(authored)
    require(n[8] == 0 < m[8] and a[8] == b"" and n[9] == m[9] == 0,
            "not an appended independently testable S8")
    require(n[5] > 0 and all((n[i], a[i]) == (m[i], b[i]) for i in range(11) if i != 8)
            and baseline[44:46] == authored[44:46],
            "S8 output changed a non-address section or the physical graph")
    s7 = rows_of(b[7], m[7], S7_BYTES)
    s8 = rows_of(b[8], m[8], S8_BYTES)
    owners = set(s7)
    require(all(row[:7] in owners and u16(row, 0) < m[5] for row in s8),
            "numeric range does not reference the exact materialized physical S7 owner")
    return {"baseline_sha256": digest(baseline), "s8_page_sha256": digest(authored),
            "physical_s5_rows": n[5], "physical_s7_rows": n[7], "authored_s8_rows": m[8],
            "s5_sha256": digest(a[5]), "s7_sha256": digest(a[7]), "s8_sha256": digest(b[8]),
            "addressed_physical_owner_keys": len({r[:7] for r in s8}),
            "scope": "fixture-only", "author_h26_modified": False}


def rows_of(data, count, size):
    require(len(data) == count * size, "short decoded fixture row has wrong bytes")
    return [data[j:j + size] for j in range(0, len(data), size)]


def u16(data, offset):
    return int.from_bytes(data[offset:offset + 2], "little")


def physical_slots(heads, edges):
    """Resolve the typed endpoint (S4 row,S5 row,side); never infer from XY."""
    slots = {}
    for i, row in enumerate(heads):
        degree = row[0] & 15
        require(1 <= degree <= 4, "fixture has unavailable S4 layout")
        for slot in range(degree):
            side = (row[0] >> (4 + slot)) & 1
            edge = u16(row, 2 + slot * 2)
            require(edge < len(edges) and u16(edges[edge], 6 + 2 * side) == i,
                    "typed S4 endpoint does not agree with S5 endpoint")
            identity = (i, edge, side)
            require(identity not in slots, "duplicate typed S4 endpoint")
            slots[identity] = slot
    expected = {(u16(edge, 6 + 2 * side), j, side)
                for j, edge in enumerate(edges) for side in (0, 1)}
    require(set(slots) == expected, "some fictional S5 endpoints have no matching S4 slot")
    return slots


def rebind_layouts(left, right):
    """Compile slot correspondence from both actual pages. Mask bits are not permissions."""
    n, a = unpack_page(left)
    m, b = unpack_page(right)
    require(n == m and left[44:46] == right[44:46]
            and all(a[i] == b[i] for i in range(11) if i not in (4, 5)),
            "can only rebind exact fictional fixture layouts")
    ah, bh = (rows_of(q[4], n[4], S4_BYTES) for q in (a, b))
    ae, be = (rows_of(q[5], n[5], S5_BYTES) for q in (a, b))
    require(all(x[1] == y[1] and (x[0] & 0xF) == (y[0] & 0xF)
                for x, y in zip(ah, bh, strict=True))
            and all(x[:4] == y[:4] and x[6:] == y[6:] for x, y in zip(ae, be, strict=True)),
            "layout changed evidence other than arm order or detached exclusion mask")
    xs, ys = physical_slots(ah, ae), physical_slots(bh, be)
    require(xs.keys() == ys.keys() and xs != ys, "expected nontrivial same-fixture typed permutation")
    return {"scope": "fictional-component-only", "layout_a_sha256": digest(left),
            "layout_b_sha256": digest(right), "physical_s5_rows": n[5],
            "head_rows": n[4], "moved_slots_count": sum(xs[k] != ys[k] for k in xs),
            "slots": [[*k, xs[k], ys[k]] for k in sorted(xs)],
            "licenses_access": False, "strict_h26_rebound": False}


def translate_slots(record, source, destination, head, edge, side, slot):
    """Resolve one checked source slot into the other layout, never a cross-edition guess."""
    pages = (record["layout_a_sha256"], record["layout_b_sha256"])
    require(source != destination and {source, destination} == set(pages),
            "exact source/target fictional page identities required")
    require(all(type(x) is int and x >= 0 for x in (head, edge, side, slot)) and side in (0, 1),
            "invalid typed local endpoint")
    i, j = (3, 4) if pages[0] == source else (4, 3)
    matches = [r for r in record["slots"] if r[:3] == [head, edge, side] and r[i] == slot]
    require(len(matches) == 1, "physical key or source slot belongs to a different layout")
    return {"head": head, "edge": edge, "side": side, "source_slot": slot,
            "destination_slot": matches[0][j], "source_page_sha256": source,
            "destination_page_sha256": destination, "licenses_access": False,
            "scope": "fictional-component-only"}


def directed_corners(iof, il, owner_count):
    """Read only explicit IOF + IL headerless fixture bodies. Do not infer reverse pairs."""
    require(type(owner_count) is int and 0 < owner_count < 100 and len(iof) == owner_count * 6,
            "incomplete explicit owner table")
    offset = 0
    out = {}
    for owner in range(owner_count):
        row = iof[owner * 6: (owner + 1) * 6]
        count = u16(row, 4)
        require(2 <= count < 96 and int.from_bytes(row[:4], "little") == offset + 94,
                "wrong explicit IOF logical pointer; implicit mode unsupported")
        targets = set()
        actual = []
        for _ in range(count):
            term = il.find(b"\0", offset + 11, offset + 57)
            require(term > offset + 11 and il[offset + 8:offset + 11] == bytes(3),
                    "invalid bounded explicit IL row")
            t = int.from_bytes(il[offset:offset + 4], "little")
            k = int.from_bytes(il[offset + 4:offset + 8], "little")
            require(t < owner_count and t != owner and t not in targets,
                    "ambiguous or invalid directed IL destination")
            targets.add(t)
            actual.append([t, k, il[offset + 11:term].decode("ascii")])
            offset = term + 1
        out[str(owner)] = actual
    require(offset == len(il), "unreferenced trailing IL bytes")
    return out
