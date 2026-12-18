"""Compare graph-key scope across the two immutable H6 author profiles.

No OEM reader, deployment, routing, or identity inference from an edge match.
"""
import argparse
import hashlib
import importlib.util
import io
import json
import struct
import zipfile
import zlib
from pathlib import Path

KEY = 0x00028012
PAIR = ((3622521, 5001847), (3622546, 5001850))
L0 = ((KEY >> 12), (KEY & 0xfff))
HEADER, ROW = 114, struct.Struct("<4iI2H")
READER_PIN = "773f658ae1a67368eee1cd91fae72dbc94fc57496b9d5e9623b0e13bfdbce90c"

PROFILES = {
    "kharkiv": (
        "fb7cf48803bdf46e1b896495904842e889693e57408d590c742b90b4c0e2ac1d",
        "Roads.NON_DRIVABLE.mp0lab",
    ),
    "kharkiv-pisochyn": (
        "b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c",
        "KHARKIV-PISOCHYN-NON-DRIVABLE.mp0lab",
    ),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load_archive(path, profile):
    data = path.read_bytes()
    digest, file = PROFILES[profile]
    if sha(data) != digest:
        raise ValueError("archive/profile revision mismatch")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        manifest = json.loads(archive.read("H6-MANIFEST.json"))
        if manifest.get("native_accepted") is not False or manifest.get("drivable") is not False:
            raise ValueError("not the expected author lab profile")
        graph = archive.read(file)
    if sha(graph) != manifest["resources"]["MP0"]["output_sha256"]:
        raise ValueError("graph does not match profile manifest")
    return graph, sorted(manifest["resources"])


def catalogue(graph):
    n = struct.unpack_from("<I", graph, 86)[0]
    begin = HEADER + 28*n
    if not 1 <= n <= 65535 or begin > len(graph) or struct.unpack_from("<H", graph, 112)[0] != n:
        raise ValueError("MP0 catalogue size")
    rows = list(ROW.iter_unpack(graph[HEADER:HEADER + ROW.size*n]))
    cursor = begin
    for x0, y0, x1, y1, start, raw, stored in sorted(rows, key=lambda r: r[4]):
        if x0>x1 or y0>y1 or not raw or not stored or start!=cursor:
            raise ValueError("MP0 catalogue row")
        cursor += stored
    if cursor != len(graph):
        raise ValueError("MP0 data extent")
    return rows


def parcel(graph, row, read):
    _, _, _, _, start, raw, stored = row
    packed = graph[start:start+stored]
    if stored == raw:
        data = packed
    else:
        stream = zlib.decompressobj()
        data = stream.decompress(packed, raw+1)
        if not stream.eof or stream.unused_data or stream.unconsumed_tail:
            raise ValueError("MP0 stream extent")
    if len(data) != raw:
        raise ValueError("MP0 logical extent")
    return read(data)


def coords(g, edge):
    return tuple(
        tuple((g["secondary"] if foreign else g["coordinates"])[idx])
        for foreign, idx in edge["ends"]
    )


def includes(row, p):
    return row[0] <= p[0] <= row[2] and row[1] <= p[1] <= row[3]


def search(graph, read):
    rows = catalogue(graph)
    p0, e0 = L0
    selection = [i for i, row in enumerate(rows) if any(includes(row, p) for p in PAIR)]
    endpoints = None
    matches = []
    for i in sorted(set([p0, *selection])):
        if i >= len(rows):
            continue
        g = parcel(graph, rows[i], read)
        if i == p0 and e0 < len(g["edges"]):
            endpoints = coords(g, g["edges"][e0])
        for k, edge in enumerate(g["edges"]):
            # Each selected occurrence must have a local endpoint; the
            # author extents bound local, not necessarily foreign endpoints.
            if i in selection and any(not foreign for foreign, _ in edge["ends"]) and tuple(sorted(coords(g,edge))) == PAIR:
                if k >= 0x1000:
                    raise ValueError("matching edge exceeds L0 key width")
                matches.append({"key": f"0x{i*4096+k:08x}", "parcel": i, "edge": k})
    return {"parcels": len(rows), "at_control_key": endpoints,
            "matching_endpoint_pair": matches, "candidate_parcels": selection,
            "mp0_sha256": sha(graph), "native_accepted": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("reader", type=Path)
    p.add_argument("kharkiv", type=Path)
    p.add_argument("dual", type=Path)
    a = p.parse_args()
    if sha(a.reader.read_bytes()) != READER_PIN:
        raise ValueError("independent reader revision mismatch")
    spec = importlib.util.spec_from_file_location("h21_independent", a.reader)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    result = {}
    for profile, path in (("kharkiv", a.kharkiv), ("kharkiv-pisochyn", a.dual)):
        g, resources = load_archive(path, profile)
        result[profile] = {**search(g, mod.read), "emitted_resources": resources}
    if tuple(sorted(result["kharkiv"]["at_control_key"])) != PAIR:
        raise ValueError("pinned control geometry changed")
    if [v["key"] for v in result["kharkiv"]["matching_endpoint_pair"]] != ["0x00028012"]:
        raise ValueError("Kharkiv control is not unique in the selected parcels")
    dual = result["kharkiv-pisochyn"]
    if dual["at_control_key"] is None or tuple(sorted(dual["at_control_key"])) == PAIR:
        raise ValueError("expected a different valid edge at the old key in the combined graph")
    if [v["key"] for v in dual["matching_endpoint_pair"]] != ["0x00013018"]:
        raise ValueError("dual endpoint-pair control is not unique in the selected parcels")
    try:
        load_archive(a.dual, "kharkiv")
    except ValueError:
        result["cross_profile_negative"] = "archive swap rejected"
    else:
        raise RuntimeError("archive swap accepted")
    result["scope"] = "revision-local index and endpoint-pair comparison only; no stable street ID or native provider"
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
