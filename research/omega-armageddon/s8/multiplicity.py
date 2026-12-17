"""Measure whether stock S8 permits several RD ordinals per physical S5 slot.

Read pinned originals only. No selected address, street names or keys exported.
"""
import hashlib
import json
import struct
from collections import Counter, defaultdict
from pathlib import Path


def count_parcel(raw, modes):
    if __package__:
        from .contract import read
    else:
        from contract import read
    c = Counter()
    edges = defaultdict(dict)
    words = defaultdict(set)
    for e, r, w in read(raw, len(modes), len(modes)):
        c["s8_rows"] += 1
        c["exact_duplicate_rows"] += w in edges[e].get(r, ())
        edges[e].setdefault(r, set()).add(w)
        words[e, w].add(r)
    c["labelled_physical_edges"] = len(edges)
    for rdmap in edges.values():
        if len(rdmap) > 1:
            c["multi_rd_edges"] += 1
            c["max_rd_per_edge"] = max(c["max_rd_per_edge"], len(rdmap))
            classes = {modes[rd] for rd in rdmap}
            c["multi_rd_mixed_iof_mode_edges"] += len(classes) > 1
    c["same_word_multiple_rd_groups"] = sum(len(ids) > 1 for ids in words.values())
    return c


def run(manifest_file, folder):
    from ncdr_mac.native_container import parts, inflate
    from ncdr_mac.zip1 import read_index, iter_decoded_blocks
    from iof.header_pair import header_checks
    from io import BytesIO

    manifest = manifest_file.read_bytes()
    if hashlib.sha256(manifest).hexdigest() != "4f89232db8240787ac4434624b62861d8e7dc9c60e16434b625aec8fa6526724":
        raise ValueError("manifest pin")
    paths = {}
    for ext in ("MP0", "RD", "IOF", "IL"):
        paths[ext], = folder.glob("*." + ext)
    inventory = [d["inventory"] for d in json.loads(manifest)["discs"] if d["reference_class"]=="REGIONAL_MAP" and
                 any(r["path"] == "DB/" + paths["MP0"].name for r in d["inventory"])]
    records, = inventory
    pins = {r["path"]: r["sha256"] for r in records}
    def pinned(kind):
        p = paths[kind]
        b = p.read_bytes()
        if hashlib.sha256(b).hexdigest() != pins["DB/" + p.name]:
            raise ValueError("unbound source role " + kind)
        return b
    def logical(kind):
        stream = BytesIO(pinned(kind))
        index = read_index(stream, max_file_bytes=256<<20)
        return b"".join(p for _, p in iter_decoded_blocks(stream, index, page_profile="native_equal_size_stored"))
    rd, iof, il = pinned("RD"), logical("IOF"), logical("IL")
    n, _ = header_checks(rd, iof, il)
    modes = bytearray(n)
    for j, (start, word) in enumerate(struct.iter_unpack("<IH", iof[94:])):
        if start and 2 <= word < 32768:
            modes[j] = 1
        elif start or not word & 32768:
            raise ValueError("unsupported IOF mode")
    _, cat, _, blocks = parts(pinned("MP0"))
    c = Counter()
    height = 0
    for row, block in zip(cat, blocks, strict=True):
        k = count_parcel(inflate(block, row[5]), modes)
        height = max(height, k.pop("max_rd_per_edge", 0))
        c.update(k)
    return dict(region=paths["MP0"].stem, parcels=len(cat), max_rd_per_edge=height,
                **c, native_test=False)


if __name__ == "__main__":
    import sys
    print(json.dumps([run(Path(sys.argv[1]), Path(folder)) for folder in sys.argv[2:]], indent=2))
