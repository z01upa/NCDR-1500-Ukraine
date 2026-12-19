"""Read-only H26 S5 metric preflight. This CLI never writes an MP0 or native word."""
import argparse
from collections import Counter
from decimal import Decimal
from hashlib import sha256
from io import BytesIO
from math import cos, floor, hypot, pi
import json
import os
from pathlib import Path
import sys
from xml.etree import ElementTree as ET
from tempfile import NamedTemporaryFile

STAGES = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(STAGES / "h26_process"),
                str(STAGES.parent / "omega-armageddon" / "transport_source")]
from h26_accept import graph, get_reader, S7
from metric_ledger import metric_rows, inverse_function

RAD = pi / 18_000_000
SEMI_MAJOR_M = 6378137.0
SEMI_MINOR_M_ROUNDED_1DP = 6356752.3
SURVEY_FEET_PER_M = 3937 / 1200
ROW_COLUMNS = ("parcel", "s5_ordinal", "osm_way", "way_pair_ordinal", "osm_from", "osm_to",
               "exact_source_wgs84_mm", "snapped_geometry_wgs84_mm",
               "straight_model_candidate_units", "established_native_word")

H26_REV = "0be0e2a960e89cdad8c0faa69f3219079fdc942f"
H26_PINS = {
    "source": "a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741",
    "mp0": "824ec2a50abba48c3657e8c894bba4d16c3dcb765140dad8b2298c7e0130b642",
    "crosswalk": "1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7",
}
H26_COUNTS = {
    "parcels": 82, "source_heads": 106061, "logical_s5": 114653,
    "physical_s5": 116090, "reciprocal_pairs": 1437, "physical_s7": 44204,
}
READER = STAGES.parent / "omega-armageddon" / "factory" / "tools" / "NCDR224_INDEPENDENT_VERIFIER.py"


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return sha256(raw).hexdigest()


def canon(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(",", ":")).encode("ascii")


def strict_json(raw):
    def pairs(items):
        result = dict(items)
        need(len(result) == len(items), "duplicate JSON property")
        return result

    def nonfinite(_):
        raise ValueError("nonfinite JSON")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)


def snapped_source(source, wanted):
    """Mirror H26's Decimal -> nearest-even 1e-5 degree XY, not float rounding."""
    need(b"<!DOCTYPE" not in source.upper() and b"<!ENTITY" not in source.upper(),
         "unsupported XML declaration")
    events = ET.iterparse(BytesIO(source), events=("start", "end"))
    _, root = next(events)
    need(root.tag == "osm", "wrong OSM document")
    depth = 1
    xy = {}
    for event, el in events:
        if event == "start":
            depth += 1
            continue
        if depth == 2:
            need(el.tag != "remark", "incomplete OSM document")
            if el.tag == "node":
                node = int(el.attrib["id"])
                if node in wanted:
                    lon, lat = (Decimal(el.attrib[k]) for k in ("lon", "lat"))
                    need(node not in xy and lon.is_finite() and lat.is_finite()
                         and abs(lon) <= 180 and abs(lat) <= 90, "bad source node")
                    xy[node] = round(lon * 100000), round(lat * 100000)
            root.remove(el)
        depth -= 1
    need(set(xy) == wanted, "incomplete source coordinates")
    return xy


def parcel_counts(decoded):
    """Independent reader: verify precisely the H26 *shape-less* S5/S7 profile."""
    s7 = {}
    total = 0
    for parcel, (_, g) in enumerate(decoded):
        # No S10 bytes AND no S10 count. Recognize only the known H26 profile;
        # do not silently reduce a future shaped edge to endpoints.
        need(not any(g["sections"][i] or g["index"][i][1] for i in (1, 3, 6, 8, 9, 10)),
             "unexpected section in H26 metric input (including S10)")
        need(not any(e["flags"] & 0x8000 for e in g["edges"]), "S10-bearing S5 in straight-only input")
        need(all(e["length_word"] == 1 for e in g["edges"]), "not the frozen H26 placeholder profile")
        total += len(g["edges"])
        sec = g["sections"][7]
        need(len(sec) == g["index"][7][1] * S7.size, "wrong S7 row extent")
        prev = -1
        for e, tag, rd in S7.iter_unpack(sec):
            need(prev < e < len(g["edges"]) and tag == 0 and rd < 2976, "invalid S7 owner, tag, or RD")
            s7[parcel, e] = rd
            prev = e
    return total, s7


def wire_copy(decoded, physical, ends, heads, ordered, source_xy):
    """Resolve an S5 endpoint via local S4 or the exact reciprocal S2 slot."""
    parcel, edge = physical
    need(type(parcel) is type(edge) is int and 0 <= parcel < len(decoded), "invalid S5 key")
    g = decoded[parcel][1]
    need(0 <= edge < len(g["edges"]), "invalid S5 slot")
    item = g["edges"][edge]
    need(tuple(map(tuple, ends)) == tuple(item["ends"]), "S5 crosswalk differs from wire readback")
    foreign_points = []
    for side, ((foreign, slot), (home, local), node) in enumerate(
            zip(item["ends"], heads, ordered, strict=True)):
        need(type(home) is type(local) is int and 0 <= home < len(decoded), "invalid S4 head key")
        target = decoded[home][1]
        need(local in target["nodes"] and target["coordinates"][local] == source_xy[node],
             "physical S4 head differs from exact decimal-snapped OSM source")
        need(foreign == (home != parcel), "S5 endpoint locality differs")
        if foreign:
            need(g["secondary"][slot] == source_xy[node], "reciprocal S2 target differs")
            foreign_points.append(source_xy[node])
        else:
            need(local == slot, "S5 local endpoint differs from the source-bound S4 head")
            incidence = g["nodes"][slot]
            lane = incidence["refs"].index(edge)
            prefix = incidence["prefix"]
            mask = prefix[1] if len(prefix) == 4 else prefix[0] >> 4
            need((mask >> lane) & 1 == side, "S4 incidence side differs")
    return foreign_points


def straight_model(start, finish):
    """Detached eight-edition straight fit, not a wire writer or curved rule."""
    x0, y0 = start
    x1, y1 = finish
    need(all(type(x) is int and -18000000 <= x <= 18000000 for x in (x0, x1))
         and all(type(y) is int and 0 <= y <= 9000000 for y in (y0, y1))
         and abs(x1-x0) <= 18000000 and start != finish,
         "straight model outside its North-hemisphere, nondegenerate XY domain")
    theta = ((y0+y1)//2)*RAD
    unrounded = hypot(abs(x1-x0)*cos(theta)*SEMI_MAJOR_M,
                      abs(y1-y0)*SEMI_MINOR_M_ROUNDED_1DP)*RAD*SURVEY_FEET_PER_M
    result = floor(unrounded + 0.5)
    need(0 < result < 2**32, "straight model outside its nonzero uint32 range")
    return result


def preflight(source, mp0, crosswalk, read, distance, *, pins=H26_PINS, expected=H26_COUNTS):
    """Return deterministic public receipt and detached *private* SI metric rows."""
    payloads = dict(source=source, mp0=mp0, crosswalk=crosswalk)
    need(pins == {key: sha(raw) for key, raw in payloads.items()}, "wrong frozen H26 inputs")
    cross = strict_json(crosswalk)
    summary, records = cross["summary"], cross["records"]
    need(summary.get("release") == "NO_GO" and summary.get("address_inference") is False,
         "wrong disabled crosswalk profile")
    _, decoded, sizes = graph(mp0, read)
    physical_count, s7 = parcel_counts(decoded)
    # Reuse the same WGS84/Karney millimetre calculation and oriented OSM way
    # occurrence validation delivered previously; do not create a competing encoder.
    source_receipt, source_rows = metric_rows(source, mp0, crosswalk, pins, distance)
    del source_receipt
    source_mm = {(p, e): (w, i, a, b, mm) for p, e, w, i, a, b, mm in source_rows}
    del source_rows
    source_xy = snapped_source(source, {node for row in records for node in row[2:4]})
    by_node, by_head, physical, foreign_points = {}, {}, set(), set()
    by_rd = Counter()
    differences, raw_metric, wire_metric, straight_units = [], [], [], []
    rows = []
    for w, i, a, b, forward, h0, h1, copies in records:
        need(type(a) is type(b) is int and a != b and forward == (a < b),
             "wrong H26 OSM direction (not a transport permission)")
        ordered, heads = ((a, b) if forward else (b, a)), (tuple(h0), tuple(h1))
        for node, head in zip(ordered, heads, strict=True):
            need(by_node.setdefault(node, head) == head and by_head.setdefault(head, node) == node,
                 "crosswalk aliases a local source head")
        want_parcels = {head[0] for head in heads}
        need({c[0] for c in copies} == want_parcels and len(copies) == len(want_parcels),
             "missing reciprocal copy or parcel")
        (x0, y0), (x1, y1) = (source_xy[a], source_xy[b])
        snapped = distance((y0 / 100000, x0 / 100000), (y1 / 100000, x1 / 100000))
        need(type(snapped) is int and snapped > 0 and (x0, y0) != (x1, y1), "zero snapped geometry")
        proposal = straight_model((x0, y0), (x1, y1))
        metrics, rds = set(), set()
        for p, e, end0, end1 in copies:
            key = p, e
            need(key not in physical, "repeated physical S5")
            physical.add(key)
            foreign_points.update(wire_copy(decoded, key, (end0, end1), heads, ordered, source_xy))
            mw, mi, ma, mb, src = source_mm[key]
            need((mw, mi, ma, mb) == (w, i, a, b), "wrong source metric binding")
            metrics.add(src)
            rds.add(s7.get(key))
            rows.append([p, e, w, i, a, b, src, snapped, proposal, None])
        need(len(metrics) == len(rds) == 1, "reciprocal copies disagree on source metric or S7")
        rd = next(iter(rds))
        if rd is not None:
            by_rd[rd] += 1
        src = next(iter(metrics))
        straight_units.append(proposal)
        raw_metric.append(src)
        wire_metric.append(snapped)
        differences.append(snapped - src)
    counts = dict(parcels=len(decoded), source_heads=len(by_head), logical_s5=len(records),
                  physical_s5=len(physical), reciprocal_pairs=len(physical)-len(records),
                  physical_s7=len(s7))
    need(len(physical) == physical_count == len(source_mm)
         and len(by_head) == summary.get("source_heads") == sum(len(g["nodes"]) for _, g in decoded)
         and counts == expected, "incomplete H26 physical/source coverage")
    by_xy = Counter(source_xy.values())
    need(all(by_xy[xy] == 1 for xy in foreign_points), "foreign S2 refers to an ambiguous source coordinate")
    rows.sort()
    # Physical copies must not double-count total distance. Use signed logical differences.
    receipt = dict(schema="map-factory-h26-s5-si-preflight-v1",
                   release="NO_GO", drivable=False, installable=False, native_accepted=False,
                   mp0_emitted=False, native_words_written=0, native_word_policy="UNRESOLVED_DO_NOT_SERIALIZE",
                   metric_scope="WGS84_KARNEY_SURFACE_LENGTH_NOT_ELEVATION_OR_ROUTE_COST",
                   source_geometry="ONE_COMPLETE_CONSECUTIVE_OSM_NODE_PAIR_PER_H26_OCCURRENCE",
                   encoded_geometry="VERIFIED_S0_S2_ENDPOINTS_NO_S10_IN_H26",
                   candidate_model="EMPIRICAL_STRAIGHT_AXES_WGS84_B_1DP_US_SURVEY_FOOT_INTEGER_MID_HALF_UP",
                   candidate_min_units=min(straight_units), candidate_max_units=max(straight_units),
                   candidate_logical_units_sum=sum(straight_units),
                   candidate_differs_from_placeholder_logical=sum(x != 1 for x in straight_units),
                   private_row_columns=ROW_COLUMNS,
                   source_binding=pins, counts=counts, source_logical_mm_min=min(raw_metric),
                   source_logical_mm_max=max(raw_metric), source_logical_mm_total=sum(raw_metric),
                   snapped_logical_mm_total=sum(wire_metric), signed_snap_minus_source_mm_min=min(differences),
                   signed_snap_minus_source_mm_max=max(differences),
                   unchanged_rounded_metric_logical=differences.count(0),
                   changed_rounded_metric_logical=sum(1 for d in differences if d != 0),
                   max_raw_parcel_bytes=max(raw for raw, _ in sizes),
                   max_stored_parcel_bytes=max(stored for _, stored in sizes),
                   s7_distinct_rd_ordinals=len(by_rd), detached_private_rows_sha256=sha(canon(rows)),
                   resource_reissue="NOT_APPLICABLE_UNCHANGED_MP0_DIGEST")
    return receipt, rows


def private_write(path, receipt, rows):
    need(path.name.endswith(".NON_DRIVABLE.metrics.private.json"), "wrong private metric filename suffix")
    temp = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix=".h26-s5-", delete=False) as f:
            temp = Path(f.name)
            f.write(canon(dict(receipt=receipt, rows=rows)) + b"\n")
        os.link(temp, path)  # no replacement, even if an existing path is a symlink
    finally:
        if temp is not None:
            temp.unlink()


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("source", "mp0", "crosswalk"):
        p.add_argument(arg, type=Path)
    p.add_argument("--reader", type=Path, default=READER)
    p.add_argument("--library", default="libproj.so.25")
    p.add_argument("--private-metrics", type=Path,
                   help="new *.NON_DRIVABLE.metrics.private.json only; never publish")
    args = p.parse_args(argv)
    try:
        blobs = [getattr(args, key).read_bytes() for key in ("source", "mp0", "crosswalk")]
        need(dict(zip(H26_PINS, map(sha, blobs), strict=True)) == H26_PINS, "wrong frozen H26 inputs")
        receipt, rows = preflight(*blobs, get_reader(args.reader), inverse_function(args.library))
        receipt["h26_commit"] = H26_REV
        if args.private_metrics is not None:
            private_write(args.private_metrics, receipt, rows)
        print(json.dumps(receipt, sort_keys=True, indent=2))
    except (ValueError, KeyError, OSError, ET.ParseError) as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
