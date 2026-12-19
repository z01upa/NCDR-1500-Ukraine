"""Write only supported, provenance-checked S5 words to a new disabled H26 MP0.

This is not a native registration, route result, or deployable map. No external
table of numbers is trusted: the unchanged MF001 preflight is rerun on the
three byte-pinned H26 inputs. Unsupported geometry aborts the complete write.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys
from xml.etree.ElementTree import ParseError
import zlib

STAGES = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(STAGES / "map_factory_001"), str(STAGES / "h26_process")]
from h26_accept import graph, validate_cross  # pinned lab graph readback
from h26_metric_preflight import (
    H26_COUNTS, H26_PINS, H26_REV, READER, ROW_COLUMNS, canon, get_reader,
    inverse_function, need, parcel_counts, preflight, sha, straight_model, strict_json,
)

BASE = "1c937dffe827431830d9e3f531a2b9272e958f8d"
SCHEMA = "map-factory-002-h26-s5-writer-v1"
MP0_NAME = "H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab"
METRIC_NAME = "H26.MAP-FACTORY-002.NON_DRIVABLE.metrics.private.json"
RECEIPT_NAME = "METRIC-WRITER.RECEIPT.json"
HEADER, CAT_STRIDE, MAX_U16 = 114, 28, 65535
CAT_ROW, S5_WORD = struct.Struct("<4iIHH"), struct.Struct("<I")
S5_STRIDE, S5_LENGTH_OFFSET = 14, 10
# MF001 numerical envelope of the original straight-road census. These are
# conservative authoring limits, not assertions about maximum native capacity.
OBSERVED_STRAIGHT_MAX_DX = 373771
OBSERVED_STRAIGHT_MAX_DY = 158907
OBSERVED_STRAIGHT_MAX_WORD = 812459
ORIGINAL_STRAIGHT_MIN_WORD = 4
SUPPORTED = "MF001_EMPIRICAL_STRAIGHT_RULE_APPLIED_TO_EXACT_AUTHORED_XY"
SHORT = "BELOW_ORIGINAL_WORD_FLOOR_2_OR_3_LOCAL_STOCK_READER_ONLY"
PROVENANCE_COLUMNS = (*ROW_COLUMNS, "experimental_word", "evidence_level")
KOSMICHNA = (0x50, 0x18)
# From the immutable H26 independent source-binding receipt. This is not
# inferred by computing a new ID from coordinate equality.
KOSMICHNA_SOURCE_ID = "8f93b19215c11ecc4ce1a0bad9870dc2aefb1b721c4c492aeebf3bfa8df3d966"


def _require_pins(source, mp0, crosswalk):
    inputs = dict(source=source, mp0=mp0, crosswalk=crosswalk)
    need(all(type(x) is bytes for x in inputs.values()), "immutable bytes required")
    need({k: sha(v) for k, v in inputs.items()} == H26_PINS,
         "wrong frozen H26 inputs (source, MP0, or final crosswalk)")


def _catalogue(mp0, n):
    return tuple(CAT_ROW.iter_unpack(mp0[HEADER:HEADER + CAT_ROW.size * n]))


def _pack_parcel(raw):
    need(46 <= len(raw) <= MAX_U16, "raw parcel extent outside ushort")
    encoder = zlib.compressobj(9, zlib.DEFLATED, 15, 8, zlib.Z_DEFAULT_STRATEGY)
    stored = encoder.compress(raw) + encoder.flush()
    # The format distinguishes raw and zlib only by logical/stored lengths.
    # A compression tie must be written as raw, never as an equal-size stream.
    return stored if len(stored) < len(raw) else raw


def _s5_start(raw, parsed):
    start, count = parsed["index"][5]
    section = parsed["sections"][5]
    need(count == len(parsed["edges"])
         and len(section) == S5_STRIDE * count
         and start >= 46 and start + len(section) <= len(raw)
         and raw[start:start + len(section)] == section,
         "S5 physical word is outside its declared LE32 record")
    return start


def _xy(parcel, edge):
    return tuple(parcel["secondary" if external else "coordinates"][which]
                 for external, which in edge["ends"])


def _candidate(start, finish, claimed):
    dx, dy = (abs(a-b) for a,b in zip(start, finish, strict=True))
    need(dx <= OBSERVED_STRAIGHT_MAX_DX and dy <= OBSERVED_STRAIGHT_MAX_DY,
         "authored XY outside MF001 observed straight displacement envelope")
    value = straight_model(start, finish)
    need(type(claimed) is int and value == claimed,
         "preflight candidate disagrees with the independently decoded physical XY")
    # No write that is indistinguishable from the old placeholder. This
    # does not make 1 an illegal OEM word or 4 a universal native minimum.
    need(2 <= value <= OBSERVED_STRAIGHT_MAX_WORD and value <= 0x7fffffff,
         "unsupported, excessive or unchanged placeholder metric word")
    return value, (SHORT if value < ORIGINAL_STRAIGHT_MIN_WORD else SUPPORTED)


def _rewrite_verified(mp0, read, preflight_receipt, private_rows, decoded_graph=None):
    """In-memory encoder kernel. Only compile_h26 authorizes production input.

    This function can also be exercised with explicitly synthetic fixture bytes.
    The CLI does not expose either custom pins or unchecked candidate numbers.
    """
    boxes, old, old_sizes = graph(mp0, read) if decoded_graph is None else decoded_graph
    n = len(boxes)
    base = HEADER + CAT_STRIDE * n
    table = _catalogue(mp0, n)
    physical_order = sorted(range(n), key=lambda p: table[p][4])
    # Validate the complete domain before allocating or staging an output.
    n_phys, s7 = parcel_counts(old)
    counts = preflight_receipt["counts"]
    need(counts["physical_s5"] == n_phys and counts["physical_s7"] == len(s7)
         and counts["parcels"] == n and preflight_receipt["release"] == "NO_GO"
         and preflight_receipt["source_binding"]["mp0"] == sha(mp0)
         and preflight_receipt["detached_private_rows_sha256"] == sha(canon(private_rows)),
         "stale preflight, wrong counts, or mixed graph/candidate digest")
    want = {}
    seen_identity = {}
    evidence = Counter()
    for r in private_rows:
        need(type(r) is list and len(r) == len(ROW_COLUMNS), "invalid metric row")
        p, e, w, i, a, b, source_mm, snapped_mm, proposed, established_native = r
        need(all(type(v) is int for v in r[:9]) and len({a,b}) == 2
             and min(w, a, b, source_mm, snapped_mm) > 0 and i >= 0
             and established_native is None,
             "missing source metric or a claimed native word")
        need(0 <= p < n and 0 <= e < len(old[p][1]["edges"]) and (p,e) not in want,
             "nonunique or outside-parcel manifest S5 key")
        parsed = old[p][1]
        start, finish = _xy(parsed, parsed["edges"][e])
        word, level = _candidate(start, finish, proposed)
        identity = (w,i)
        row_data = (a,b,source_mm,snapped_mm,word,level,start,finish,s7.get((p,e)))
        if identity in seen_identity:
            previous, owners = seen_identity[identity]
            need(row_data == previous and p not in owners and len(owners) == 1,
                 "reciprocal identity differs in S5 metric, order, endpoints, or S7")
            owners.add(p)
        else:
            seen_identity[identity] = (row_data, {p})
        need(parsed["edges"][e]["length_word"] == 1, "unexpected original metric word")
        want[p,e] = (r, word, level)
        evidence[level] += 1
    all_keys = {(p,e) for p,(_,g) in enumerate(old) for e in range(len(g["edges"]))}
    need(set(want) == all_keys and len(want) == n_phys > 0
         and len(seen_identity) == counts["logical_s5"]
         and n_phys - len(seen_identity) == counts["reciprocal_pairs"],
         "partial S5 metric rewrite is not supported")

    new_table = list(table)
    payload = bytearray()
    patched = {}
    for p in physical_order:
        raw, parsed = old[p]
        target = bytearray(raw)
        s5_start = _s5_start(raw, parsed)
        for e in range(len(parsed["edges"])):
            at = s5_start + e * S5_STRIDE + S5_LENGTH_OFFSET
            need(S5_WORD.unpack_from(raw, at)[0] == 1, "unexpected original wire word")
            S5_WORD.pack_into(target, at, want[p,e][1])
        data = bytes(target)
        _, _, _, _, where, old_raw, old_disk = table[p]
        need(len(data) == old_raw <= MAX_U16, "changed or overflowing logical parcel size")
        store = _pack_parcel(data) if data != raw else mp0[where:where + old_disk]
        offset = base + len(payload)
        need(0 <= offset <= 0xffffffff and 0 < len(store) <= len(data) <= MAX_U16,
             "physical descriptor overflows")
        new_table[p] = (*table[p][:4], offset, old_raw, len(store))
        patched[p] = data
        payload.extend(store)
    head = bytearray(mp0[:HEADER])
    prior_span = S5_WORD.unpack_from(head, 90)[0]
    # H26 +90 is a zero sentinel. Maintain it exactly. The generic synthetic
    # harness also verifies the nonzero byte-span branch without assigning OEM semantics.
    if prior_span:
        need(prior_span == len(mp0) - base and len(payload) <= 0xffffffff,
             "inconsistent physical data extent")
        S5_WORD.pack_into(head, 90, len(payload))
    aux = mp0[HEADER + CAT_ROW.size*n:base]
    result = bytes(head) + b"".join(CAT_ROW.pack(*r) for r in new_table) + aux + bytes(payload)

    # Separately reparse the generated container and every S5 record using
    # the original independent reader. Reverse only those four byte fields
    # to prove byte-for-byte equality of all other uncompressed sections.
    after_boxes, new, new_sizes = graph(result, read)
    read_table = _catalogue(result, n)
    need(after_boxes == boxes and read_table == tuple(new_table)
         and sorted(range(n), key=lambda p: read_table[p][4]) == physical_order
         and result[HEADER + CAT_ROW.size*n:base] == aux
         and result[:90] == mp0[:90] and result[94:HEADER] == mp0[94:HEADER]
         and result[64:84] == mp0[64:84]
         and S5_WORD.unpack_from(result,90)[0] == (len(payload) if prior_span else 0),
         "repacked header, catalogue, or preserved region metadata differs")
    decoded_words = 0
    sizes = []
    for p, ((before,g),(after,h)) in enumerate(zip(old,new,strict=True)):
        need(len(before) == len(after) and after == patched[p]
             and g["index"] == h["index"] and len(g["edges"]) == len(h["edges"]),
             "decoded layout/edge ordinals differ")
        restored = bytearray(after)
        for e, (ie,oe) in enumerate(zip(g["edges"],h["edges"],strict=True)):
            word = want[p,e][1]
            need(oe["length_word"] == word
                 and {k:v for k,v in oe.items() if k != "length_word"} ==
                     {k:v for k,v in ie.items() if k != "length_word"}
                 and _xy(h,oe) == _xy(g,ie),
                 "independent readback changed geometry, flags, or wrong metric word")
            at = h["index"][5][0] + e*S5_STRIDE + S5_LENGTH_OFFSET
            need(S5_WORD.unpack_from(after,at)[0] == word, "independent measured LE32 word mismatch")
            S5_WORD.pack_into(restored,at,ie["length_word"])
            decoded_words += 1
        need(bytes(restored) == before and h["sections"][7] == g["sections"][7],
             "non-S5-length bytes changed in a decoded parcel")
        sizes.append([p, old_sizes[p][0], old_sizes[p][1], new_sizes[p][0], new_sizes[p][1]])
    need(decoded_words == n_phys, "readback failed complete S5 domain")
    rows = [[*row, word, level] for _, (row,word,level) in sorted(want.items())]
    info = {
        "layout_only_changes": ["S5+10 LE32", "physical descriptor offset/stored size",
                                "physical data extent at +90 only if it was nonzero"],
        "independent_raw_byte_inverse_for_every_parcel": True,
        "independent_s5_words_read_back": decoded_words,
        "all_s7_bytes_and_all_physical_keys_unchanged": True,
        "max_raw_bytes": max(raw for raw,_ in new_sizes),
        "max_stored_bytes": max(disk for _,disk in new_sizes),
        "min_raw_headroom": MAX_U16-max(raw for raw,_ in new_sizes),
        "raw_overflow_count": 0,
        "packed_overflow_count": 0,
        "raw_fallback_parcels": sum(raw == disk for raw,disk in new_sizes),
        "stored_size_changes": sum(a[1] != b[1] for a,b in zip(old_sizes,new_sizes,strict=True)),
        "input_plus90": prior_span,
        "output_plus90": S5_WORD.unpack_from(result,90)[0],
        "mp0_plus64_unchanged": True,
        "compression_zlib_runtime": zlib.ZLIB_RUNTIME_VERSION,
        "parcel_descriptor_summary_sha256": sha(canon(sizes)),
        "candidate_min_word": min(r[-2] for r in rows),
        "candidate_max_word": max(r[-2] for r in rows),
        "candidate_word_2_count": sum(r[-2] == 2 for r in rows),
        "candidate_word_3_count": sum(r[-2] == 3 for r in rows),
        "evidence_by_physical_copy": dict(sorted(evidence.items())),
    }
    return result, info, rows


def compile_h26(source, mp0, crosswalk, read, distance):
    """Compile a disabled graph, public receipt, and private row evidence from exact H26."""
    _require_pins(source,mp0,crosswalk)
    need(S5_WORD.unpack_from(mp0,90)[0] == 0, "unexpected nonzero H26 +90 lab sentinel")
    need(distance((0.,0.),(0.,1.)) == 111319491,
         "WGS84 independent geodesic dependency failed its reference value")
    verified, metric_rows = preflight(source,mp0,crosswalk,read,distance)
    need(verified["counts"] == H26_COUNTS and verified["s7_distinct_rd_ordinals"] == 2976,
         "H26 graph or RD domain changed")
    original = graph(mp0,read)
    c = strict_json(crosswalk)
    _,_,old_physical = validate_cross(c,mp0,original[1])
    need(KOSMICHNA in old_physical, "missing source-bound H26 Kosmichna control")
    # Protect the known current key as well as the complete source incidence set.
    _, s7 = parcel_counts(original[1])
    need(s7.get(KOSMICHNA) == 1106, "Kosmichna S7/RD control moved")
    result, checks, updated = _rewrite_verified(mp0,read,verified,metric_rows,original)
    chosen = next(r[-2] for r in updated if tuple(r[:2]) == KOSMICHNA)
    receipt = {
        "schema": SCHEMA, "release": "NO_GO", "drivable": False,
        "installable": False, "native_accepted": False, "native_routes_tested": False,
        "live_provider_used": False, "iso_created": False, "firmware_modified": False,
        "source_binding": dict(H26_PINS), "source_graph_commit": H26_REV,
        "code_base_commit": BASE, "input_mp0_sha256": sha(mp0), "output_mp0_sha256": sha(result),
        "input_mp0_bytes": len(mp0), "output_mp0_bytes": len(result),
        "counts": dict(H26_COUNTS), "private_row_columns": list(PROVENANCE_COLUMNS),
        "private_rows_sha256": sha(canon(updated)),
        "preflight_receipt_sha256": sha(canon(verified)),
        "experimental_words_written": len(updated),
        "established_native_words_claimed": 0,
        "geometry_scope": "COMPLETE_CONSECUTIVE_OSM_NODE_PAIR_NO_S10",
        "separate_geodesic_origin": "EXACT_SOURCE_AND_SNAPPED_WGS84_KARNEY_MM_DIAGNOSTIC_ONLY",
        "encoded_word_origin": SUPPORTED,
        "unresolved_policy": "ABORT_IF_ANY_UNKNOWN_OR_PARTIAL;_DISABLED_SHORT_WORDS_2_3_EXPLICITLY_LABELED",
        "kosmichna": {"input_and_output_key": "0x00050018", "rd_ordinal": 1106,
                      "source_identity_sha256": KOSMICHNA_SOURCE_ID, "experimental_word": chosen},
        "dependent_resource_receipt_status": "CHECK_REBIND_IN_INTEGRATOR;_NOT_WRITTEN_BY_METRIC_WRITER",
        "preservation": checks,
    }
    return result, receipt, updated


def _stage(out, result, receipt, rows):
    files = {
        MP0_NAME: result,
        METRIC_NAME: canon(dict(receipt=receipt, rows=rows)) + b"\n",
        RECEIPT_NAME: json.dumps(receipt, indent=2, sort_keys=True).encode("utf-8") + b"\n",
    }
    need(not out.exists() and not out.is_symlink(), "refuse existing output directory")
    # Reserve a fresh private directory atomically, then publish the receipt
    # last. A failed stage has no success receipt and removes only our files.
    out.mkdir(mode=0o700)
    created = []
    try:
        for n, b in files.items():
            q = out/n
            with q.open("xb") as f:
                created.append(q)
                f.write(b)
            need(q.read_bytes() == b, "staged bytes differ on disk")
        need({p.name for p in out.iterdir()} == set(files), "foreign file in output directory")
    except BaseException:
        for q in reversed(created):
            q.unlink(missing_ok=True)
        try:
            out.rmdir()
        except OSError:
            pass
        raise


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    for arg in ("source","mp0","crosswalk","out"):
        ap.add_argument(arg,type=Path)
    ap.add_argument("--reader",type=Path,default=READER)
    ap.add_argument("--library",default="libproj.so.25")
    a = ap.parse_args(argv)
    try:
        inputs = tuple(p.read_bytes() for p in (a.source,a.mp0,a.crosswalk))
        # Reject ineligible input before loading anything or touching output.
        _require_pins(*inputs)
        b, receipt, rows = compile_h26(*inputs,get_reader(a.reader),inverse_function(a.library))
        _stage(a.out,b,receipt,rows)
        print(json.dumps(receipt,indent=2,sort_keys=True))
        return 0
    except (ValueError, KeyError, OSError, ParseError, zlib.error) as exc:
        print(f"BLOCKED: {exc}",file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

