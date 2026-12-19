"""Independent wire-only H6 author geometry control for the detached metric model.

No source-occurrence proof, no H26, no changed graph. Incoming bytes pinned.
"""
import argparse
from collections import Counter, defaultdict
from pathlib import Path
import json
from zipfile import ZipFile

from h26_metric_preflight import READER, canon, get_reader, graph, need, parcel_counts, sha, straight_model


H6_ZIP = "b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c"
H6_MP0 = "87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0"
MEMBER = "KHARKIV-PISOCHYN-NON-DRIVABLE.mp0lab"


def audit(source, reader):
    need(sha(source.read_bytes()) == H6_ZIP, "not the reviewed H6 control archive")
    with ZipFile(source) as z:
        mp0 = z.read(MEMBER)
    need(sha(mp0) == H6_MP0, "wrong H6 MP0")
    _, decoded, sizes = graph(mp0, reader)
    physical, s7 = parcel_counts(decoded)
    need(physical == 116050 and not s7 and len(decoded) == 78, "wrong H6 fixture domain")
    homes = defaultdict(set)
    for p, (_, g) in enumerate(decoded):
        for head in g["nodes"]:
            homes[g["coordinates"][head]].add((p, head))
    rows = []
    refs = defaultdict(dict)
    for p, (_, g) in enumerate(decoded):
        for i, edge in enumerate(g["edges"]):
            by_side, ordered_xy = [], []
            for foreign, slot in edge["ends"]:
                if foreign:
                    point = g["secondary"][slot]
                    need(len(homes[point]) == 1, "ambiguous external endpoint")
                    head = next(iter(homes[point]))
                    need(head[0] != p, "external endpoint inside current parcel")
                else:
                    point, head = g["coordinates"][slot], (p, slot)
                by_side.append(head)
                ordered_xy.append(point)
            identity = tuple(by_side)
            cand = straight_model(*ordered_xy)
            copies = refs[identity]
            need(p not in copies and p in {home[0] for home in identity}, "duplicate or unrelated physical copy")
            copies[p] = (i, cand)
            rows.append([p, i, cand])
    logical = Counter()
    for identity, copies in refs.items():
        values = {cand for _, cand in copies.values()}
        need(set(copies) == {x[0] for x in identity} and len(values) == 1, "bad reciprocal H6 metric")
        logical[next(iter(values))] += 1
    need(len(refs) == 114653 and physical-len(refs) == 1397, "wrong H6 reciprocal domain")
    return dict(schema="map-factory-straight-h6-wire-control-v1", release="NO_GO", installable=False,
                drivable=False, native_accepted=False, h26_used=False, mp0_emitted=False,
                raw_osm_measured=False, archive_sha256=H6_ZIP, member_sha256=H6_MP0,
                evidence="H6_MP0_WIRE_GEOMETRY_ONLY_NOT_H26_NOT_NATIVE",
                physical_s5=len(rows), logical_wire_edge_pairs=len(refs),
                reciprocal_pairs=physical-len(refs), parcels=len(decoded),
                max_raw_parcel_bytes=max(raw for raw, _ in sizes),
                max_stored_parcel_bytes=max(stored for _, stored in sizes),
                s10_edges=0, all_wire_words_were_1=True,
                distinct_rounded_model_words=len(logical), min_model_word=min(logical), max_model_word=max(logical),
                model_equal_to_placeholder_logical=logical[1],
                model_sum_logical_units=sum(word * count for word, count in logical.items()),
                no_native_serialization=True, physical_model_keys_sha256=sha(canon(rows)))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=Path)
    p.add_argument("--reader", type=Path, default=READER)
    a = p.parse_args()
    print(json.dumps(audit(a.archive, get_reader(a.reader)), indent=2, sort_keys=True))
