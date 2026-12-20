"""Read an application-only frame and stage hashed evidence for independent review.

This module never asserts actual FILESYS, W32A/W32H, CDFS or Data Manager.
There is no OEM interaction, state manufacture, or acceptance switch.
"""

from __future__ import annotations
from argparse import ArgumentParser
from dataclasses import dataclass
import json
from pathlib import Path
import re
from struct import Struct

from provider_sources_017 import BASE, MAP_PROBE, ROM_PROBE, ROM_REOPEN, dump, need, sha

REFERENCE_SHA = "547528c95e64c20dfa476c67885ebeb052ff5c127974854b9d1712dbf58a18e3"
BYTE_FRAME = 20272
FIELDS = Struct("<12I")
EVENT = Struct("<10I")
ROWS = 96
BYTES = 16384
DATA = FIELDS.size + ROWS * EVENT.size
MAGIC = 0x37314650
UNSET = 0xffffffff
DIRECTORY = 0x10
ATTR, OPEN, SIZE, SEEK, READ, CLOSE, MISSING = range(1, 8)
ROLES = ("ROM", *MAP_PROBE)


def expect(cond, message):
    need(cond, "application measurement mismatch: " + message)


def strict_json(content):
    def unique(pairs):
        result = dict(pairs)
        need(len(result) == len(pairs), "JSON field repeated")
        return result

    return json.loads(content, object_pairs_hook=unique,
                      parse_constant=lambda _s: (_ for _ in ()).throw(ValueError("invalid JSON numeral")))


def exact_fields(obj, keys):
    need(type(obj) is dict and obj.keys() == set(keys.split()), "unexpected observer fields")


def token(s):
    return type(s) is str and re.fullmatch(r"[A-Za-z0-9_-]{4,64}", s) is not None


def u32(n):
    return type(n) is int and 0 < n < UNSET


def hex_digest(h):
    return type(h) is str and re.fullmatch(r"[0-9a-f]{64}", h) is not None


def take(path, maximum):
    # Capture files are explicit, bounded ordinary input; no paths from JSON.
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= maximum,
         "bounded ordinary evidence file required")
    with path.open("rb") as f:
        result = f.read(maximum + 1)
    need(len(result) <= maximum, "oversized evidence file")
    return result


@dataclass(frozen=True)
class Row:
    op: int
    role: int
    gen: int
    handle: int
    offset: int
    request: int
    result: int
    error: int
    payload: int
    reserved: int

    def blank(self):
        return self.offset == self.request == 0 and self.payload == UNSET


@dataclass(frozen=True)
class Frame:
    epoch: str
    application_pid: int
    application_tid: int
    optical: bool
    first_failure: int
    rows: tuple[Row, ...]
    payload: bytes


def decode(raw):
    expect(type(raw) is bytes and len(raw) == BYTE_FRAME, "capture extent")
    (magic, ver, size, done, optical, first_failure, hi, lo, pid, tid, count, used) = FIELDS.unpack_from(raw)
    expect((magic, ver, size, done) == (MAGIC, 1, BYTE_FRAME, 1), "capture identity, version or completion")
    expect(optical in (0, 1) and (hi or lo) and (bool(pid) == bool(tid)) and UNSET not in (pid, tid),
           "scope, nonce or optional caller IDs")
    expect(0 < count <= ROWS and used <= BYTES and (first_failure <= count or first_failure == UNSET),
           "record, byte or failure count")
    expect(not any(raw[FIELDS.size + count * EVENT.size:DATA]), "unused records not zero")
    # A failed ReadFile could alter caller buffer state; keep bad producer data
    # private rather than mistaking unused bytes for a successful observation.
    if not first_failure:
        expect(not any(raw[DATA + used:]), "undeclared bytes beyond capture payload")
    events = tuple(Row(*EVENT.unpack_from(raw, FIELDS.size + i * EVENT.size)) for i in range(count))
    expect(all(e.reserved == 0 and e.role in range(1, 7) and e.op in range(1, 8) for e in events),
           "unknown record role or operation")
    return Frame(f"{hi:08x}{lo:08x}", pid, tid, bool(optical), first_failure, events, raw[DATA:DATA + used])


def summarize(f, oracle):
    """Reconstitute two full ROM observations and resource windows without emitting bytes."""
    if f.first_failure:
        fail = None if f.first_failure == UNSET else f.rows[f.first_failure - 1]
        return {"measurement": "reported_application_failure", "first_failed_record": f.first_failure,
                "first_failed_operation": fail.op if fail else None,
                "first_reported_error": fail.error if fail else None}, {}

    i = 0
    cursor = 0
    openings = {}
    compared = {}
    verified_rom_reads = 0

    def next_row(op, role, gen, handle=None):
        nonlocal i
        expect(i < len(f.rows), "short ordered operations")
        e = f.rows[i]
        i += 1
        expect((e.op, e.role, e.gen) == (op, ROLES.index(role) + 1, gen),
               "wrong role, generation or operation order")
        if handle is not None:
            expect(e.handle == handle, "foreign actual client handle")
        return e

    def attributes(role):
        e = next_row(ATTR, role, 0, 0)
        expect(e.blank() and e.error == 0 and e.result != UNSET and not e.result & DIRECTORY,
               "file attributes were not a regular file")

    def read_object(role, spec, gen, plan):
        nonlocal cursor, verified_rom_reads
        e = next_row(OPEN, role, gen)
        h = e.handle
        expect(e.blank() and u32(h) and (e.result, e.error) == (1, 0), "wrong open result")
        open_index = i
        m = next_row(SIZE, role, gen, h)
        expect(m.blank() and m.result == spec["bytes"] and m.error == 0, "file size differs")
        windows = {(w["offset"], w["request"]): w for w in spec["probe_windows"]}
        fragments = []
        for off, count in plan:
            w = windows[off, count]
            s = next_row(SEEK, role, gen, h)
            expect((s.offset, s.request, s.result, s.error, s.payload) == (off, 0, off, 0, UNSET),
                   "actual seek didn't reach requested offset")
            d = next_row(READ, role, gen, h)
            expect((d.offset, d.request, d.result, d.error, d.payload) ==
                   (off, count, w["count"], 0, cursor), "short, wrong, duplicate or borrowed read")
            expect(d.result <= len(f.payload) - cursor, "short captured read buffer")
            raw = f.payload[cursor:cursor + d.result]
            cursor += d.result
            expect(sha(raw) == w["sha256"], "bytes do not agree with independent source window")
            fragments.append(raw)
        z = next_row(CLOSE, role, gen, h)
        expect(z.blank() and (z.result, z.error) == (1, 0), "real close operation absent")
        openings[gen] = (role, h, open_index, i)
        if role == "ROM":
            expect(len(fragments[0]) == 64 and sha(fragments[0] + fragments[1]) == spec["sha256"],
                   "full 6,663-byte content mismatch")
            verified_rom_reads += 1
        compared.setdefault(role, []).append({"generation": gen, "windows_bound": len(fragments),
                                              "matched_sample_bytes": sum(map(len, fragments))})

    spec = oracle["rom"]
    attributes("ROM")
    read_object("ROM", spec, 1, ROM_PROBE)
    read_object("ROM", spec, 2, ROM_REOPEN)
    absent = next_row(MISSING, "ROM", 0, UNSET)
    expect(absent.blank() and absent.result == 0 and absent.error in (2, 3), "missing-path control absent")
    if f.optical:
        for g, role in enumerate(MAP_PROBE, 3):
            spec = oracle["media"]["resources"][role]
            attributes(role)
            plan = [(w["offset"], w["request"]) for w in spec["probe_windows"]]
            read_object(role, spec, g, plan)
    expect(i == len(f.rows) and cursor == len(f.payload), "unbound trailing records or payload")
    return {"measurement": "bytes_and_application_records_consistent_only",
            "matched_full_rom_objects": verified_rom_reads,
            "matched_rom_separate_open_generations": [1, 2],
            "compared_resource_windows": compared, "matched_missing_path_control": True,
            "complete_map_file_sha_observed_in_client": False}, openings


def correlate(observer, log, raw, f, oracle, g):
    """Correlate an *asserted* observer envelope with private log slices.

    No raw monitor format is privileged or trusted by this generic carrier.
    Source/volume/provider claims still require independent review of the log.
    """
    exact_fields(observer, "schema boot nonce application_sha256 frame_sha256 "
                           "trace_sha256 source_image_sha256 caller opens mounted")
    need(observer["schema"] == "omega017.provider-observer-envelope.v1" and token(observer["boot"]),
         "missing asserted boot context")
    need(observer["nonce"] == f.epoch and hex_digest(observer["application_sha256"])
         and observer["frame_sha256"] == sha(raw) and observer["trace_sha256"] == sha(log)
         and observer["source_image_sha256"] == oracle["rom"]["addressed_image_sha256"],
         "observer digest/nonce context mismatch")
    caller = observer["caller"]
    exact_fields(caller, "pid tid")
    need(u32(caller["pid"]) and u32(caller["tid"]), "observer omitted recorded client identity")
    if f.application_pid:
        need((f.application_pid, f.application_tid) == (caller["pid"], caller["tid"]),
             "claimed current caller disagrees with reported application API results")

    mounted = observer["mounted"]
    if f.optical:
        exact_fields(mounted, "token generation media_sha256")
        need(token(mounted["token"]) and u32(mounted["generation"])
             and mounted["media_sha256"] == oracle["media"]["iso_sha256"],
             "claimed optical source/epoch not bound to exact media")
    else:
        need(mounted is None, "optical mount cannot be joined to a ROM-only application frame")

    need(type(observer["opens"]) is list and len(observer["opens"]) == len(g) and bool(g),
         "missing asserted provider object transitions")
    last_raw = 0
    for k, claim in enumerate(observer["opens"], 1):
        exact_fields(claim, "generation role caller_handle opened_record closed_record "
                            "provider object_token mount raw_start raw_end")
        role, handle, a, b = g[k]
        need(all(type(claim[x]) is int for x in ("generation", "caller_handle", "opened_record", "closed_record"))
             and (claim["generation"], claim["role"], claim["caller_handle"],
                  claim["opened_record"], claim["closed_record"]) == (k, role, handle, a, b)
             and token(claim["object_token"]), "provider observation joins wrong role/object/or generation")
        where = claim["raw_start"], claim["raw_end"]
        need(all(type(x) is int for x in where) and last_raw <= where[0] < where[1] <= len(log),
             "observer events do not map to chronological private raw slices")
        last_raw = where[1]
        if role == "ROM":
            need(claim["provider"] == "rom_object_claim" and claim["mount"] is None,
                 "ROM object cannot borrow the optical provider")
        else:
            exact_fields(claim["mount"], "token generation media_sha256")
            need(u32(claim["mount"]["generation"]) and claim["provider"] == "cdfs_object_claim"
                 and claim["mount"] == mounted, "CD open from a foreign media epoch/provider")
    return {"correlation": "claimed_context_and_raw_ranges_bound_requires_independent_review",
            "provider_raw_range_count": len(g), "observer_is_not_proof_of_oem_service_identity": True}


def review(raw, oracle, observer=None, raw_trace=None):
    f = decode(raw)
    outcome, g = summarize(f, oracle)
    need((observer is None) == (raw_trace is None), "pass both observer envelope and raw trace, or neither")
    side = {"correlation": "no_observer", "provider_raw_range_count": 0}
    if observer is not None:
        side = correlate(observer, raw_trace, raw, f, oracle, g)
    return {"schema": "omega017.provider-evidence-review.v1", "base": BASE,
            "release": "BLOCKER 001 / NO_GO", "capture_sha256": sha(raw), "application": outcome,
            "observer": side, "requires_independent_review": True,
            "native_fields_attested": False, "native_windows_ce": False,
            "native_w32a": False, "native_w32h": False, "native_cdfs": False,
            "native_data_manager": False, "authorized_for_driving": False, "new_gates_promoted": []}


def main():
    p = ArgumentParser(description=__doc__)
    p.add_argument("--reference", type=Path, required=True)
    p.add_argument("--frame", type=Path, required=True)
    p.add_argument("--observer", type=Path)
    p.add_argument("--raw-trace", type=Path)
    a = p.parse_args()
    try:
        source = take(a.reference, 131_072)
        need(sha(source) == REFERENCE_SHA, "not the exact independent reference")
        frame = take(a.frame, BYTE_FRAME)
        report = review(frame, strict_json(source), strict_json(take(a.observer, 32_768)) if a.observer else None,
                        take(a.raw_trace, 16_777_216) if a.raw_trace else None)
    except (OSError, ValueError, KeyError, TypeError) as e:
        p.exit(2, f"OMEGA 017 provider measure held: {e}\n")
    print(dump(report), end="")


if __name__ == "__main__":
    main()
