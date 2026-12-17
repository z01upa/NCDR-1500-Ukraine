"""Read-only, pinned BeNeLux S5 control census. No coordinates or OEM bytes emitted."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys
import zlib

PIN = "5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a"


def need(condition, message):
    if not condition:
        raise ValueError(message)


def run(data, read):
    need(hashlib.sha256(data).hexdigest() == PIN, "stock reference mismatch")
    need(data[:13] == b"(*$SIEMENS&^)", "wrong magic")
    count = struct.unpack_from("<I", data, 86)[0]
    need(count == 7766 == struct.unpack_from("<H", data, 112)[0], "wrong parcel count")
    entries = list(struct.iter_unpack("<4iIHH", data[114:114+24*count]))
    cursor = 114+28*count
    for off, unpacked, packed in sorted(r[4:] for r in entries):
        need(off == cursor and unpacked and packed, "extent mismatch")
        cursor += packed
    need(cursor == len(data), "EOF mismatch")
    stats = Counter()
    failures = []
    witnesses = []
    for parcel, entry in enumerate(entries):
        offset, raw_size, packed_size = entry[4:]
        d = zlib.decompressobj()
        raw = d.decompress(data[offset:offset+packed_size], raw_size+1)
        need(len(raw) == raw_size and d.eof and not d.unused_data and not d.unconsumed_tail,
             "compressed extent mismatch")
        try:
            payload = read(raw)
        except ValueError as exc:
            failures.append(dict(parcel=parcel, reason=str(exc)))
            continue
        stats["strict_parcels"] += 1
        local = payload["coordinates"]
        foreign = payload["secondary"]
        heads = payload["nodes"]
        stats["surplus_coincident_logical_heads"] += len(heads)-len({local[i] for i in heads})
        for eid, edge in enumerate(payload["edges"]):
            (a, j), (b, k) = edge["ends"]
            if a or b:
                stats["foreign_edges"] += 1
                stats["equal_xy_foreign_edges"] += (foreign if a else local)[j] == (foreign if b else local)[k]
                continue
            stats["local_edges"] += 1
            stats["local_edges_high_bit"] += bool(edge["flags"] & 0x8000)
            stats["local_same_head_edges"] += j == k
            if j != k and local[j] == local[k]:
                stats["local_distinct_head_equal_xy"] += 1
                stats["local_distinct_head_equal_xy_positive_word"] += edge["length_word"] > 0
                witnesses.append(dict(parcel=parcel, s5_ordinal=eid, heads=[j,k],
                                      degree=[len(heads[j]["refs"]),len(heads[k]["refs"])],
                                      s5_raw_length_word=edge["length_word"],
                                      high_flag_bit=bool(edge["flags"] & 0x8000),
                                      payload_sha256=hashlib.sha256(raw).hexdigest()))
    return dict(reference_sha256=PIN, catalogue_parcels=count, counts=dict(stats),
                rejected_parcels=failures, witnesses=witnesses, release="NO_GO",
                limits="Stock structural existence only; no city metric or routing conclusion.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("factory", type=Path, help="directory containing independent reader in tools/")
    ap.add_argument("stock", type=Path, help="lawfully available BNLZ.MP0")
    args = ap.parse_args()
    sys.path.insert(0, str(args.factory.resolve()))
    from tools.NCDR224_INDEPENDENT_VERIFIER import read
    print(json.dumps(run(args.stock.read_bytes(), read), indent=2, sort_keys=True))
