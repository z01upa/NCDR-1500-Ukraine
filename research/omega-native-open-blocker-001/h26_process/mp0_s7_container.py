"""H26 deterministic, disabled author MP0/S7 repacker.

Inputs: NO_GO geometry-only MP0, pinned RD and a detached per-parcel S7 manifest.
Never builds a carrier, modifies the input files or admits the result to native use.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
from struct import Struct, unpack_from
import sys
import zlib

ROOT = Path(__file__).resolve().parent.parent
for p in ("h25_process", "h21_process"):
    sys.path.insert(0, str(ROOT / p))
from graph_scope import catalogue as read_catalogue, parcel as independently_read_parcel, READER_PIN
from s7_parcel_lab import install_decoded

HEADER = 114
ROW = Struct("<4iIHH")
S7 = Struct("<HBI")
CAP = 65535
ORDINAL_CAP = 4096
NO_GO = b"(*$SIEMENS&^)NO_GO"
RD_PIN = "21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108"
H23_MP0 = "87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0"
H23_TYPED = "fb8288caf7622014e08b8ddb869cf1961db269fa83353eec3860b603ced0177e"
H25_S7 = "2301d676af5d862c385fd28856dffc3ad5b3ecfde2282e60e5c432786e53c920"
H25_SCHEMA = "h25-author-s7-detached-v1"
H26_SCHEMA = "h26-author-s7-detached-v1"
SCHEMA = "h26-lab-mp0-s7-container-proof-v1"
CONTROL_ID = "8f93b19215c11ecc4ce1a0bad9870dc2aefb1b721c4c492aeebf3bfa8df3d966"


def must(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def reject_constant(token):
    raise ValueError(f"nonfinite JSON token: {token}")


def strict_json(raw):
    def pairs(values):
        d = {}
        for k, v in values:
            must(k not in d, "duplicate JSON key")
            d[k] = v
        return d
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=reject_constant)


def strict_pin(pin):
    must(type(pin) is str and len(pin) == 64 and all(c in "0123456789abcdef" for c in pin), "invalid SHA-256 pin")
    return pin


def layout(data):
    must(data.startswith(NO_GO) and len(data) >= HEADER, "not a geometry-only NO_GO MP0")
    n, reported = unpack_from("<II", data, 86)
    end = HEADER + 28*n
    must(1 <= n <= CAP and n == unpack_from("<H", data, 112)[0] and end <= len(data),
         "catalogue count/extent")
    must(reported in (0, len(data)-end), "MP0 +90 reported extent conflicts with file")
    entries = tuple(ROW.iter_unpack(data[HEADER:HEADER+ROW.size*n]))
    extent = end
    order = sorted(range(n), key=lambda j: entries[j][4])
    for j in order:
        x0, y0, x1, y1, start, logical, stored = entries[j]
        must(x0 <= x1 and y0 <= y1 and start == extent and 46 <= logical <= CAP and 0 < stored <= logical,
             f"bad descriptor for parcel {j}")
        extent += stored
    must(extent == len(data), "container extent/gap or trailing bytes")
    aux = data[HEADER+ROW.size*n:end]
    must(list(entries) == read_catalogue(data), "independent catalogue disagree")
    return entries, aux, order, reported


def image_topology(raw, parsed, p):
    must(len(parsed["edges"]) <= ORDINAL_CAP, f"parcel {p} S5 exceeds 12-bit local key")
    must(len(raw) <= CAP, f"parcel {p} uncompressed uint16 extent")


def logical_chunk(image, row):
    _, _, _, _, offset, logical, stored = row
    encoded = image[offset:offset+stored]
    must(len(encoded) == stored, "short physical chunk")
    if stored == logical:
        return encoded
    obj = zlib.decompressobj()
    dec = obj.decompress(encoded, logical+1)
    must(obj.eof and not obj.unused_data and not obj.unconsumed_tail and len(dec) == logical,
         "uncompressed extent/zlib termination")
    return dec


def stored_chunk(raw):
    must(46 <= len(raw) <= CAP, "logical parcel uint16 extent")
    c = zlib.compressobj(9, zlib.DEFLATED, 15, 8, zlib.Z_DEFAULT_STRATEGY)
    packed = c.compress(raw) + c.flush()
    return packed if len(packed) < len(raw) else raw


def read_rd(rd):
    must(digest(rd) == RD_PIN and len(rd) >= 94, "wrong canonical author RD")
    n = unpack_from("<I", rd, 86)[0]
    must(n == 2976 and len(rd) == 94+60*n, "RD logical stride/count")
    return tuple(unpack_from("<I", rd, 94+60*k)[0] for k in range(n))


def wire_manifest(raw, base_sha, expected_sha):
    must(digest(raw) == strict_pin(expected_sha), "S7 detached manifest pin mismatch")
    m = strict_json(raw)
    must(type(m) is dict and raw == canonical(m)+b"\n", "S7 manifest canonical bytes")
    must(m.get("schema") in (H25_SCHEMA,H26_SCHEMA)
         and m.get("graph_sha256") == base_sha and m.get("rd_sha256") == RD_PIN
         and m.get("release") == "NO_GO" and m.get("installable") is False
         and m.get("native_accepted") is False and m.get("order") == "parcel,S5,RD"
         and m.get("rd_filter") is None, "S7 manifest release, pins, or policy")
    if m["schema"] == H25_SCHEMA:
        must(base_sha == H23_MP0 and expected_sha == H25_S7, "H25 full manifest may only replay the original capacity guard")
    staged = {}
    must(type(m["parcels"]) is list and m["parcels"], "manifest has no parcels")
    last = -1
    for a in m["parcels"]:
        k = a["parcel"]
        must(type(k) is int and last < k < 1<<20 and type(a["rows"]) is int and 0 < a["rows"] <= ORDINAL_CAP,
             "manifest parcel order or row count")
        given = bytes.fromhex(a["wire_hex"])
        must(a["wire_hex"] == given.hex() and len(given) == a["rows"]*7 and digest(given) == a["wire_sha256"],
             "manifest S7 physical bytes/count/digest")
        last = k
        staged[k] = given
    return m, staged


def expected_wire(typed, rd_cities, base_sha, schema, base_typed):
    must(type(typed) is dict and typed["graph_sha256"] == base_sha and typed["rd_sha256"] == RD_PIN
         and typed.get("release") == "NO_GO" and typed.get("native_accepted") is False,
         "typed graph/RD/release flags")
    records = typed["records"]
    if schema == H26_SCHEMA:
        must(type(base_typed) is dict and digest(canonical(base_typed)) == H23_TYPED,
             "H26 requires exact H23 typed provenance as reference")
        previous = base_typed["records"]
        must(type(previous) is dict and previous.keys() == records.keys(), "changed logical source occurrence set")
    else:
        must(digest(canonical(typed)) == H23_TYPED and base_sha == H23_MP0, "wrong H23 bindings")
        previous = records
    must(type(records) is dict and len(records) == 43374, "wrong logical address occurrence count")
    used = set()
    by_parcel = {}
    multi = 0
    for identity, row in records.items():
        strict_pin(identity)
        must(type(row) is list and len(row) == 3, "typed occurrence shape")
        city, rd, refs = row
        must(type(city) is int and type(rd) is int and 0 <= rd < len(rd_cities) and rd_cities[rd] == city,
             "typed occurrence RD/city foreign key")
        must(row[:2] == previous[identity][:2] and type(refs) is list and refs
             and len(refs) >= len(previous[identity][2]), "stale RD owner or lost physical copy")
        multi += len(refs) > 1
        for kind, p, e in refs:
            must(kind == "S5_EDGE" and type(p) is type(e) is int and 0 <= p < 1<<20 and 0 <= e < ORDINAL_CAP
                 and (p,e) not in used, "wrong S5 namespace/key, or duplicate physical copy")
            used.add((p,e))
            by_parcel.setdefault(p, []).append((e,rd))
    must({rd for rs in by_parcel.values() for _,rd in rs} == set(range(len(rd_cities))),
         "not all author RD ordinals represented")
    detached = {p:b"".join(S7.pack(e,0,rd) for e,rd in sorted(rs))
                for p,rs in sorted(by_parcel.items())}
    return detached, len(used), multi


def read_independently(path):
    must(digest(path.read_bytes()) == READER_PIN, "unpinned independent parcel reader")
    spec = spec_from_file_location("h26_independent", path)
    mod = module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.read


class CapacityError(ValueError):
    def __init__(self, rows):
        self.rows = rows
        super().__init__("unsigned 16-bit parcel overflow: " + json.dumps(rows, sort_keys=True))


def repack(base, rd, typed, detached, read, *, pins, baseline_typed=None):
    """Return a disabled S7-only draft and reproducible evidence, or raise before output."""
    basic = ("geometry", "s7")
    must(type(pins) is dict and set(pins) == set(basic), "two external manifest/geometry pins required")
    base_pin = strict_pin(pins["geometry"])
    must(digest(base) == base_pin, "wrong geometry MP0 pin")
    m, wanted = wire_manifest(detached, base_pin, pins["s7"])
    parsed_typed = strict_json(typed)
    typed_pin = digest(canonical(parsed_typed))
    must(typed_pin == m["typed_manifest_sha256"], "wrong geometry typed manifest pin")
    if m["schema"] == H26_SCHEMA:
        must(parsed_typed.get("schema") == "h26-typed-rd-occurrence-v1"
             and m.get("old_typed_manifest_sha256") == parsed_typed.get("old_typed_manifest_sha256") == H23_TYPED
             and m.get("crosswalk_records_sha256") == strict_pin(parsed_typed.get("crosswalk_records_sha256")),
             "mixed H23/fresh crosswalk provenance")
    rd_cities = read_rd(rd)
    proved, copies, multi = expected_wire(parsed_typed, rd_cities, base_pin, m["schema"],
                                          None if baseline_typed is None else strict_json(baseline_typed))
    must(proved == wanted and copies == m["physical_rows"] and multi == m["multi_copy_occurrences"]
         and m["occurrences"] == 43374, "S7 bytes or counts disagree with independent typed expansion")
    return repack_checked(base, wanted, read, len(rd_cities)), m, parsed_typed


def repack_checked(base, wanted, read, rd_count):
    """Raw unit-testable engine; use repack() for authorized file generation with pins."""
    rows, aux, physical_order, reported = layout(base)
    must(bool(wanted) and type(wanted) is dict and set(wanted) <= set(range(len(rows))),
         "S7 manifest references nonexistent parcel")
    raw_before = []
    planned = []
    overflow = []
    for p, row in enumerate(rows):
        raw = logical_chunk(base,row)
        v = read(raw)
        image_topology(raw,v,p)
        must(not any(v["sections"][t] or v["index"][t][1] for t in (7,8,9)), "addressed source is ineligible")
        wire = wanted.get(p,b"")
        if wire:
            must(len(wire)%7 == 0 and len(wire)//7 <= ORDINAL_CAP, "S7 wire extent")
            dest = len(raw)+len(wire)
            if dest > CAP:
                overflow.append({"parcel":p, "required_logical_bytes":dest, "S7_rows":len(wire)//7})
        raw_before.append(raw)
    if overflow:
        raise CapacityError(overflow)
    catalog = list(rows)
    buf = bytearray()
    new_logical = [b""]*len(rows)
    for p in physical_order:
        row = rows[p]
        before = raw_before[p]
        patch_rows = wanted.get(p,b"")
        if patch_rows:
            changed, parsed, records = install_decoded(before,patch_rows,read,rd_count)
            packed = stored_chunk(changed)
        else:
            changed = before
            packed = base[row[4]:row[4]+row[6]]
        new_logical[p] = changed
        at = HEADER + 28*len(rows) + len(buf)
        must(0 <= at <= 0xffffffff and 0 < len(packed) <= len(changed) <= CAP, "record descriptor width")
        catalog[p] = (*row[:4],at,len(changed),len(packed))
        planned.append((p,len(before),len(changed),len(packed)))
        buf.extend(packed)
    header = bytearray(base[:HEADER])
    if reported:
        must(len(buf) <= 0xffffffff, "+90 physical data extent")
        header[90:94] = len(buf).to_bytes(4,"little")
    result = bytes(header) + b"".join(ROW.pack(*row) for row in catalog) + aux + bytes(buf)
    reread, r_aux, r_order, new_reported = layout(result)
    must(reread == tuple(catalog) and r_aux == aux and r_order == physical_order
         and result[:90] == base[:90] and result[94:HEADER] == base[94:HEADER],
         "catalogue/order/retained region metadata changed")
    observed = 0
    for p, row in enumerate(reread):
        before = read(raw_before[p])
        after = independently_read_parcel(result,row,read)
        wire = wanted.get(p,b"")
        logical = logical_chunk(result,row)
        must(logical == new_logical[p] and len(logical) == len(raw_before[p])+len(wire),
             "independent reparsed logical size mismatch")
        must(after["sections"][7] == wire and after["index"][7][1] == len(wire)//7
             and all(after["sections"][t] == before["sections"][t] for t in range(11) if t!=7)
             and all(after["index"][t][1] == before["index"][t][1] for t in range(11) if t!=7)
             and not any(after["sections"][t] or after["index"][t][1] for t in (8,9)),
             "only S7, counts, and relative section offsets may change")
        observed += len(wire)//7
    return result, {
        "parcels":len(rows), "parcels_rewritten":len(wanted), "S7_rows":observed, "S8_rows":0, "S9_rows":0,
        "max_logical_parcel":max(row[5] for row in reread), "max_stored_parcel":max(row[6] for row in reread),
        "physical_mp0_bytes":len(result),"physical_data_bytes_after_catalogue":len(buf),
        "physical_extents_contiguous":True,"ordered_spatial_rectangles_preserved":True,
        "catalogue_auxiliary_bytes_unchanged":True,"all_non_S7_section_bytes_unchanged":True,
        "decoded_source_and_result_parcel_count":len(rows), "mp0_plus_90":new_reported,
        "mp0_plus_64_unchanged":True,"compression_runtime":zlib.ZLIB_RUNTIME_VERSION,
        "descriptor_receipts_sha256":digest(canonical(planned))
    }


def run(args):
    read = read_independently(args.reader)
    base, rd = args.geometry.read_bytes(), args.rd.read_bytes()
    typed, detached = args.typed.read_bytes(), args.detached.read_bytes()
    (result,info), m, t = repack(base,rd,typed,detached,read,pins={
        "geometry":args.geometry_sha256, "s7":args.manifest_sha256
    }, baseline_typed=None if args.baseline_typed is None else args.baseline_typed.read_bytes())
    must(args.output.name.endswith(".MP0.lab"), "output must use the disabled .MP0.lab extension")
    compared = None
    if args.h23_geometry:
        h23 = args.h23_geometry.read_bytes()
        must(digest(h23) == H23_MP0, "wrong H23 geometry baseline")
        compared = [i for i in range(HEADER) if h23[i]!=result[i]]
        must(set(compared) <= {86,87,88,89,112,113}, "header differences vs H23 exceed counts")
    try:
        with args.output.open("xb") as fh:
            try:
                fh.write(result)
            except OSError:
                args.output.unlink()
                raise
    except FileExistsError:
        raise ValueError("refuse to overwrite an existing laboratory artifact") from None
    raw_proof = {"schema":SCHEMA,"geometry_mp0_sha256":digest(base),"patched_mp0_sha256":digest(result),
                 "s7_manifest_sha256":digest(detached),"rd_sha256":digest(rd),
                 "geometry_typed_manifest_sha256":digest(canonical(t)), "physical_copies":m["physical_rows"],
                 "multi_copy_occurrences":m["multi_copy_occurrences"],"geometry_h23_header_changed_byte_offsets":compared,
                 "non_installable":True,"native_accepted":False,"release":"NO_GO"}
    return raw_proof | info


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("geometry", "rd", "typed", "detached", "reader", "output"):
        p.add_argument(key, type=Path)
    p.add_argument("--geometry-sha256", required=True)
    p.add_argument("--manifest-sha256", required=True)
    p.add_argument("--baseline-typed", type=Path)
    p.add_argument("--h23-geometry", type=Path)
    a = p.parse_args()
    print(json.dumps(run(a),sort_keys=True,indent=2))


if __name__ == "__main__":
    main()
