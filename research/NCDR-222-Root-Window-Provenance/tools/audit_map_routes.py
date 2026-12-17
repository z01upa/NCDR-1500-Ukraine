#!/usr/bin/env python3
"""Read-only census of candidate OEM graph layouts. Not a routing test."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import sys
import struct

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ncdr_mac import mp0


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def local_incidence(raw):
    """Compare independent endpoint and node incidence representations."""
    if len(raw) < 46:
        raise ValueError("short")
    offsets, counts = zip(*struct.iter_unpack("<HH", raw[:44]))
    if (tuple(sorted(offsets)) != offsets or offsets[0] != 46
            or offsets[-1] + int.from_bytes(raw[44:46], "little") != len(raw)
            or counts[0] != counts[4] or offsets[5]-offsets[4] != 10*counts[4]
            or offsets[6]-offsets[5] != 14*counts[5]):
        raise ValueError("section bounds or stride")
    incident = [[] for _ in range(counts[4])]
    secondary = set()
    for eid, edge in enumerate(struct.iter_unpack("<5HI", raw[offsets[5]:offsets[6]])):
        for i, mask in ((3, 4096), (4, 8192)):
            target = edge[i]
            if edge[0] & mask:
                if target >= counts[2]:
                    raise ValueError("secondary index")
                secondary.add(target)
            else:
                if target >= counts[4]:
                    raise ValueError("primary index")
                incident[target].append(eid)

    head = nodes = 0
    while head < counts[4]:
        pos = offsets[4] + 10*head
        degree = raw[pos] & 15
        if not 1 <= degree <= 7:
            raise ValueError("unsupported degree")
        width = 2 if degree >= 5 else 1
        if head + width > counts[4]:
            raise ValueError("truncated continuation")
        if width == 2 and incident[head + 1]:
            raise ValueError("edge points to continuation")
        refs = struct.unpack_from("<%dH" % degree, raw, pos + 2*width)
        if sorted(refs) != incident[head]:
            raise ValueError("incidence mismatch")
        nodes += 1
        head += width
    return nodes, counts[5], len(secondary)


def audit(path):
    before = digest(path)
    head = mp0.inspect(path)
    if head["mode"] != "STRICT_KNOWN_PROFILE":
        raise ValueError("census requires an independently identified original")
    outcomes = Counter()
    examples = defaultdict(list)
    metrics = Counter()
    for block_id in range(head["block_count"]):
        try:
            raw = mp0.raw_block(path, block_id)
        except ValueError as exc:
            result = "container: " + str(exc)
        else:
            try:
                nodes, edges, secondary = local_incidence(raw)
                result = "valid local incidence"
                metrics["edges"] += edges
                metrics["nodes"] += nodes + secondary
                metrics["secondary occurrences"] += secondary
                metrics["empty graphs"] += not edges
            except ValueError as exc:
                result = "layout/incidence: " + str(exc)
        outcomes[result] += 1
        if len(examples[result]) < 5:
            examples[result].append(block_id)
    after = digest(path)
    if before != after or before != head["sha256"]:
        raise ValueError("OEM input changed")
    return {"original": path.name, "sha256": before, "original_unchanged": True,
            "blocks": head["block_count"], "outcomes": dict(outcomes),
            "example_zero_based_block_ids": dict(examples),
            "accepted_graph_totals": dict(metrics),
            "companions": {p.suffix: p.stat().st_size
                           for p in sorted(path.parent.glob(path.stem + ".*")) if p.is_file()}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path, nargs="+")
    args = parser.parse_args()
    print(json.dumps({"scope": "Only section 4/5 local incidence; rejects are unsupported, not bad OEM data",
                      "discs": [audit(path) for path in args.original]},
                     ensure_ascii=False, indent=2))
