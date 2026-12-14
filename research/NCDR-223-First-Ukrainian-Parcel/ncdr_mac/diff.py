from pathlib import Path
import hashlib

def byte_diff(left, right, limit=128):
    """Positional file diff, not alignment or an edit-distance algorithm."""
    if not 1 <= limit <= 4096:
        raise ValueError("range limit must be 1..4096")
    left, right = Path(left), Path(right)
    hashes = [hashlib.sha256(), hashlib.sha256()]
    sizes, ranges = [0, 0], []
    pos, current, changed, spans = 0, None, 0, 0
    def emit(end):
        nonlocal spans, current
        if current is not None:
            spans += 1
            if len(ranges) < limit:
                ranges.append(dict(offset=current, length=end-current))
            current = None
    with left.open("rb") as a, right.open("rb") as b:
        while True:
            x, y = a.read(1 << 20), b.read(1 << 20)
            if not x and not y:
                emit(pos); break
            for i, data in enumerate((x, y)):
                hashes[i].update(data)
                sizes[i] += len(data)
            if x == y:
                emit(pos); pos += len(x); continue
            common = min(len(x), len(y))
            for i, (p, q) in enumerate(zip(x, y)):
                if p != q:
                    changed += 1
                    if current is None: current = pos + i
                elif current is not None: emit(pos + i)
            extra = max(len(x), len(y)) - common
            if extra:
                if current is None: current = pos + common
                changed += extra
            pos += common + extra
    return dict(equal=changed == 0, changed_bytes=changed, changed_ranges=spans, ranges=ranges,
                complete_range_list=spans <= limit, sizes=sizes, sha256=[h.hexdigest() for h in hashes])

def semantic_diff(left, right, limit=128):
    from . import mp0
    if not 1 <= limit <= 4096: raise ValueError("event limit must be 1..4096")
    a,b = mp0.inspect(left),mp0.inspect(right)
    if a.get("mode") == "UNKNOWN_FORMAT" or b.get("mode") == "UNKNOWN_FORMAT":
        raise ValueError("Semantic diff requires two recognized containers")
    left_rows, right_rows = mp0.blocks(left), mp0.blocks(right)
    left_blocks, right_blocks = ({r["id"]:r for r in rows} for rows in (left_rows,right_rows))
    events, counts, total = [], {}, 0
    def emit(kind, **data):
        nonlocal total
        counts[kind] = counts.get(kind, 0) + 1
        total += 1
        if len(events) < limit: events.append({"category":kind, **data})
    if a["header"] != b["header"]:
        keys = sorted(k for k in a["header"].keys() | b["header"].keys() if a["header"].get(k) != b["header"].get(k))
        emit("STRUCTURE_CHANGED", scope="header", keys=keys)
    for ident in sorted(left_blocks.keys() | right_blocks.keys()):
        x,y = left_blocks.get(ident),right_blocks.get(ident)
        if x is None or y is None:
            emit("INDEX_CHANGED", block=ident, change="added" if x is None else "removed")
            continue
        if x.get("offset") != y.get("offset"):
            emit("BLOCK_RELOCATED", block=ident, old=x.get("offset"), new=y.get("offset"))
        if not x.get("raw_sha256") or not y.get("raw_sha256"):
            emit("UNKNOWN_DIFFERENCE", block=ident, reason="unverified raw payload")
        elif x["raw_sha256"] != y["raw_sha256"]:
            emit("CONTENT_CHANGED", block=ident, old=x["raw_sha256"], new=y["raw_sha256"])
        elif x.get("compressed_sha256") != y.get("compressed_sha256"):
            emit("COMPRESSION_CHANGED", block=ident)
    if a.get("sha256") != b.get("sha256") and not total:
        emit("UNKNOWN_DIFFERENCE", scope="non-indexed bytes")
    return dict(equal=a.get("sha256")==b.get("sha256"), left_sha256=a.get("sha256"), right_sha256=b.get("sha256"),
                events=events, counts=counts, complete_event_list=total<=limit,
                limits=["Block identity compared by verified index; shifted index semantics need separate validation.",
                        "Does not certify routing, pointer equivalence, or unindexed OEM bytes."])
