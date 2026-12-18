"""H25 non-installable *decoded parcel* S7 insertion; no MP0 container writer."""
from pathlib import Path
from struct import Struct, unpack_from, pack_into
import hashlib, importlib.util, json, sys, zlib

GRAPH = "87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0"
RD = "21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108"
TYPED = "fb8288caf7622014e08b8ddb869cf1961db269fa83353eec3860b603ced0177e"
ROW = Struct("<HBI")
PAIR = Struct("<HH")

def digest(b):
    return hashlib.sha256(b).hexdigest()

def must(ok, what):
    if not ok:
        raise ValueError(what)

def install_decoded(raw, rows, read, rd_count):
    """Insert only an empty original S7 section; preserve all non-S7 bytes."""
    before = read(raw)
    idx, sec = before["index"], before["sections"]
    must(not any(sec[i] or idx[i][1] for i in (7,8,9)), "existing addresses")
    must(len(rows) > 0 and len(rows) % ROW.size == 0, "S7 wire extent")
    decoded = tuple(ROW.iter_unpack(rows))
    must(all(tag == 0 and e < min(4096, len(before["edges"])) and rd < rd_count
             for e, tag, rd in decoded), "S7 edge, tag, or RD domain")
    must(decoded == tuple(sorted(set(decoded))) and len({e for e, _, _ in decoded}) == len(decoded),
         "S7 author order/duplicate/edge ambiguity")
    must(len(raw) + len(rows) <= 65535, "decoded parcel exceeds uint16")
    start = idx[7][0]
    out = bytearray(raw[:start] + rows + raw[start:])
    PAIR.pack_into(out, 28, start, len(decoded))
    for i in (8,9,10):
        pack_into("<H", out, i*4, idx[i][0] + len(rows))
    after = read(out)
    must(after["index"][7] == (start, len(decoded)) and after["sections"][7] == rows,
         "independent reader S7 boundary")
    must(all(bytes(after["sections"][i]) == sec[i] for i in range(11) if i != 7)
         and all(after[k] == before[k] for k in ("nodes","edges","coordinates","secondary","runs")),
         "non-S7 data changed")
    authored = bytes(out)
    del out[start:start+len(rows)]
    out[:46] = raw[:46]
    must(bytes(out) == raw, "inverse parcel mismatch")
    return authored, after, decoded

def replay(graph_path, rd_path, typed_path, reader_path):
    # H23 and H21 supply provenance schema and independent container/parcel readers.
    root = Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(root / "h23_process"))
    from typed_reissue import strict_json, canon
    from graph_scope import catalogue, READER_PIN
    g, rd = graph_path.read_bytes(), rd_path.read_bytes()
    typed = strict_json(typed_path.read_bytes())
    must((digest(g), digest(rd), digest(canon(typed)), digest(reader_path.read_bytes())) ==
         (GRAPH, RD, TYPED, READER_PIN), "canonical pins disagree")
    n = unpack_from("<I", rd, 86)[0]
    must(len(rd) == 94 + 60*n, "RD extent")
    spec = importlib.util.spec_from_file_location("h25_reader", reader_path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    all_rows = {}
    pilot = typed["records"]["8f93b19215c11ecc4ce1a0bad9870dc2aefb1b721c4c492aeebf3bfa8df3d966"]
    must(pilot == [0,1106,[["S5_EDGE",19,24]]], "wrong author pilot")
    for city, ordinal, copies in typed["records"].values():
        must(0 <= ordinal < n and unpack_from("<I",rd,94+60*ordinal)[0] == city, "RD domain")
        for kind, p, e in copies:
            must(kind == "S5_EDGE", "not an S5")
            all_rows.setdefault(p, []).append((e,0,ordinal))
    cat = catalogue(g)
    must(len(all_rows) > 0 and set(all_rows) <= set(range(len(cat))), "parcel domain")
    receipts = []
    overflow = []
    for p, rows in sorted(all_rows.items()):
        *_, at, size, stored = cat[p]
        dat = g[at:at+stored]
        raw = dat if size == stored else zlib.decompress(dat)
        must(len(raw) == size, "decoded size")
        required = len(raw) + ROW.size * len(rows)
        if required > 65535:
            overflow.append((p,required,len(rows)))
        if p != 19:
            continue
        wire = ROW.pack(24,0,1106)
        authored, after, decoded = install_decoded(raw, wire, m.read, n)
        # Re-serialize the new parcel directory from independent readback,
        # then hash the resulting complete decoded parcel without persisting it.
        replayed=b"".join(PAIR.pack(*p) for p in after["index"])+raw[44:46]+b"".join(after["sections"])
        must(replayed == authored and m.read(replayed) == after and len(replayed)==len(raw)+len(wire), "parcel replay mismatch")
        receipts.append((p,len(decoded),digest(replayed)))
        if p == 19:
            must((24,0,1106) in decoded, "Kosmichna missing or cross-revision")
    must(sum(map(len,all_rows.values())) == 44186 and len(receipts) == 1, "binding coverage or pilot")
    return {"schema":"h25-decoded-parcel-proof-v1","graph_sha256":GRAPH,"rd_sha256":RD,
            "candidate_parcels":len(all_rows),"candidate_rows":44186,
            "parcel_uint16_overflow_count_if_all_inserted":len(overflow),
            "overflow_candidate_rows":sum(o[2] for o in overflow),
            "max_required":max((o[1] for o in overflow), default=None),
            "pilot_parcels":len(receipts),"pilot_rows":1,"parcel_receipts_sha256":digest(canon(receipts)),
            "control":"0x00013018","native_accepted":False,"media_emitted":False,"release":"NO_GO"}

if __name__ == "__main__":
    if len(sys.argv) != 5:
        raise SystemExit("usage: s7_parcel_lab.py MP0 RD TYPED_JSON INDEPENDENT_READER")
    print(json.dumps(replay(*(Path(s) for s in sys.argv[1:])),sort_keys=True,indent=2))
