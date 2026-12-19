"""Strict offline reviewer for an ordinary CE guest ROM-probe memory snapshot.

It compares observed bytes, sequencing and artifact bindings. It does not boot
CE, issue a system/protection call, authenticate an operator, or authorize a
release. Text markers belong to the independent capture wrapper, not CE.
"""
from __future__ import annotations

from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import re
import struct

BASE = "2875b66de35029b05fa3d7714e6a9797087bbc90"
PIN_006 = "c986cfd437d6254257a47baff290e4e8d1282e56c4a7f2c181d6dd965776b57f"
ROM = "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
PACKET = "4495eea7860fad9e029a87e3b94ca424d39f25bd344c0bdbc91de17a94509b86"
COMPLETE_FILE = "b34d0458dcc30cc9a130520969ba66a8de5f06e3d605b61540ebf3263328c77e"
HEAD = "4218763263bba92a61700b55546c581e7e7fd1286cb89245cf75505181a49553"
TAIL = "88bd9ec36fc9614d44e4b596234fe70c50daf9f8e10faf4ea328e1afa5253477"
PATH = r"\Windows\LK841_17.fnt"
MISSING_PATH = r"\Windows\__OMEGA_007_ABSENT_9A371EDB__.FNT"
SCOPES = {"operator_claimed_stock_guest", "host_only", "synthetic"}
WRAP = "omega-007-rom-observation-submission-v1"
UNSET = 0xffffffff
FILE_SIZE = 6663
COUNT = 64
OFFSETS = (0, 6652, FILE_SIZE)
ACTUAL_COUNTS = (64, 11, 0)
HEADER = struct.Struct("<19I")
SAMPLE = struct.Struct("<7I64s")
FRAME_SIZE = HEADER.size + SAMPLE.size * 3
FRAME_FIELDS = (
    "magic", "version", "frame_size", "nonce_hi", "nonce_lo", "phase", "first_fault",
    "attributes", "attributes_error", "handle", "open_error", "file_size", "size_error",
    "close_success", "close_error", "missing_handle", "missing_error",
    "missing_close_success", "missing_close_error",
)
PHASES = {
    1: "initialize_probe", 2: "rom_path_attributes", 3: "createfile_rom",
    4: "file_size", 5: "seek_head", 6: "read_head", 7: "seek_tail", 8: "read_tail",
    9: "seek_eof", 10: "read_eof", 11: "close_rom", 12: "missing_path_open",
    13: "cleanup_if_missing_path_unexpectedly_exists", 14: "complete",
}
SHA = re.compile(r"[0-9a-f]{64}\Z")
BOOT = re.compile(r"[A-Za-z0-9_.-]{8,80}\Z")
NONCE = re.compile(r"[0-9a-f]{16}\Z")
IDENT = re.compile(r"[1-9][0-9]{0,9}\Z")


def require(value, reason):
    if not value:
        raise ValueError(reason)


def dig(data):
    return sha256(data).hexdigest()


def load_json(raw):
    def strict(pairs):
        out = {}
        for k, v in pairs:
            require(k not in out, "duplicate JSON key")
            out[k] = v
        return out
    return json.loads(raw, object_pairs_hook=strict)


def bounded(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, "oversized private input")
    return data


def stock_reference(receipt, first_range, packet):
    """Anchor prefix/tail at the same ROM FILES object in the exact 006 receipt."""
    require(dig(receipt) == PIN_006, "wrong OMEGA 006 reference receipt")
    ref = load_json(receipt)
    require(ref["path"] == PATH and ref["logical_file_bytes"] == FILE_SIZE
            and ref["inputs_sha256"]["addressed_image"] == ROM
            and ref["inputs_sha256"]["transport_packet_415"] == PACKET
            and ref["full_file_sha256"] == COMPLETE_FILE
            and ref["first_range"] == {"offset": 0, "size": COUNT, "sha256": HEAD}
            and ref["last_range_not_used_for_gate"] == {"offset": 6652, "size": 11, "sha256": TAIL}
            and ref["native_bytes_observed"] is False,
            "unexpected frozen reference content")
    require(len(packet) == FILE_SIZE + 1 and dig(packet) == PACKET,
            "wrong ROM transport packet")
    full = packet[:FILE_SIZE]  # the last byte belongs to transport padding
    require(dig(full) == COMPLETE_FILE and len(first_range) == COUNT
            and dig(first_range) == HEAD and full[:COUNT] == first_range,
            "unmatched independent first ROM range")
    tail = full[6652:]
    require(len(tail) == 11 and dig(tail) == TAIL, "unmatched independent tail ROM range")
    return first_range, tail, b""


def matched(regex, value):
    return isinstance(value, str) and regex.fullmatch(value)


def observe_binding(meta, raw_log, frame):
    keys = {"schema", "base", "scope", "boot_id", "nonce", "rom_sha256",
            "snapshot_sha256", "raw_log_sha256", "probe_image_sha256"}
    require(isinstance(meta, dict) and set(meta) == keys and meta["schema"] == WRAP
            and meta["base"] == BASE and meta["rom_sha256"] == ROM,
            "wrong submission schema or pinned ROM")
    scope, boot, nonce = (meta[k] for k in ("scope", "boot_id", "nonce"))
    require(isinstance(scope, str) and scope in SCOPES and matched(BOOT, boot)
            and matched(NONCE, nonce) and nonce != "0" * 16
            and matched(SHA, meta["probe_image_sha256"]),
            "bad observation label")
    require(dig(raw_log) == meta["raw_log_sha256"] and dig(frame) == meta["snapshot_sha256"],
            "capture artifact SHA-256 mismatch")

    markers = []
    for line in raw_log.splitlines():
        if line.startswith(b"MF7-"):
            try:
                markers.append(line.decode("ascii").split(" "))
            except UnicodeDecodeError as exc:
                raise ValueError("malformed observation marker") from exc
    expected = ["MF7-COLD", "MF7-LAUNCH", "MF7-FRAME"]
    labels = [fields[0] for fields in markers]
    registered_claim = labels == [expected[0], "MF7-W32A", *expected[1:]]
    require(labels == expected or registered_claim,
            "duplicated, out-of-order or absent cold/launch/frame observation")
    cold, launch, snap = markers[0], markers[-2], markers[-1]
    require(cold == ["MF7-COLD", boot, ROM] and len(launch) == 6 and len(snap) == 6
            and launch[:3] == ["MF7-LAUNCH", boot, nonce]
            and snap[:3] == ["MF7-FRAME", boot, nonce]
            and launch[3:5] == snap[3:5]
            and all(matched(IDENT, value) and int(value) <= UNSET for value in launch[3:5])
            and launch[5] == meta["probe_image_sha256"]
            and snap[5] == meta["snapshot_sha256"],
            "different boot, run nonce, debugger thread/process or captured image")
    require(not registered_claim or (
        scope == "operator_claimed_stock_guest" and
        markers[1] == ["MF7-W32A", boot, "W32A", "63", "20"]),
        "unbound or non-guest W32A marker")
    return scope, nonce, registered_claim


def layout(frame):
    require(len(frame) == FRAME_SIZE == 352, "wrong memory snapshot size")
    row = dict(zip(FRAME_FIELDS, HEADER.unpack_from(frame), strict=True))
    require((row["magic"], row["version"], row["frame_size"]) == (0x37304D4F, 1, 352)
            and row["phase"] in PHASES and row["first_fault"] in {0, *range(2, 13)},
            "wrong memory snapshot format or phase")
    samples = tuple(SAMPLE.unpack_from(frame, HEADER.size + i * SAMPLE.size) for i in range(3))
    require(tuple((s[0], s[1]) for s in samples) == tuple((o, COUNT) for o in OFFSETS),
            "unexpected feed, seek offsets or request widths")
    return row, samples


def analyze_app(row, samples, reference):
    """
    Decode ordinary application results, not guest, boot or W32A authenticity.
    A partially captured app is allowed only before the earliest unfinished API.
    """
    attrs = row["attributes"]
    steps = {
        2: (row["attributes_error"] != UNSET,
            attrs != UNSET and bool(attrs & 0x40) and not bool(attrs & (0x2000 | 0x10))
            and row["attributes_error"] == 0),
        3: (row["open_error"] != UNSET,
            row["handle"] not in (0, UNSET) and row["open_error"] == 0),
        4: (row["size_error"] != UNSET,
            row["file_size"] == FILE_SIZE and row["size_error"] == 0),
        11: (row["close_error"] != UNSET, row["close_success"] == 1 and row["close_error"] == 0),
        12: (row["missing_error"] != UNSET,
             row["missing_handle"] == UNSET and row["missing_error"] in (2, 3)),
    }
    observed_reads, first_byte_mismatch = [], None
    for i, (s, expected_count) in enumerate(zip(samples, ACTUAL_COUNTS, strict=True)):
        offset, request, seek, seek_err, success, actual, read_err, buf = s
        steps[5 + i * 2] = (seek_err != UNSET, seek == offset and seek_err == 0)
        steps[6 + i * 2] = (read_err != UNSET,
                             success == 1 and actual == expected_count and read_err == 0)
        if read_err != UNSET:
            require(success in (0, 1) and (actual <= request or actual == UNSET),
                    "impossible recorded ReadFile status or count")
        if steps[6 + i * 2][1]:
            same = buf[:actual] == reference[i]
            if not same and first_byte_mismatch is None:
                first_byte_mismatch = 6 + i * 2
            observed_reads.append({"offset": offset, "requested": request, "actual": actual,
                                   "sha256": dig(buf[:actual]), "matches": same})

    passed, failure, missing = [], None, None
    for i in range(2, 13):
        returned, ok = steps[i]
        if not returned:
            missing = i
            break
        if not ok:
            failure = i
            break
        passed.append(i)
    phase, recorded_fault = row["phase"], row["first_fault"]
    for k in ("close_success", "missing_close_success"):
        require(row[k] in (0, 1, UNSET), "non-BOOL recorded CloseHandle status")
    if first_byte_mismatch is not None and failure is not None:
        require(first_byte_mismatch < failure, "read content was reported after a failed dependency")
    if phase == 14:
        require(recorded_fault == (failure or 0) and (failure is not None or missing is None),
                "finished snapshot contradicts its recorded API results")
        if failure is not None:
            for i in range(failure + 1, 13):
                if 3 < failure < 11 and i == 11:
                    require(steps[i][0], "opened handle was not offered for cleanup")
                else:
                    require(not steps[i][0], "operations after the first failed dependency")
        if row["missing_handle"] not in (UNSET, 0):
            require(row["missing_close_success"] in (0, 1) and row["missing_close_error"] != UNSET,
                    "unexpected file was not offered for cleanup")
        else:
            require(row["missing_close_success"] == row["missing_close_error"] == UNSET,
                    "unexpected cleanup for a nonexistent handle")
    else:
        require(phase == 1 or phase >= (failure or missing or 1),
                "phase contradicts prior API results")
        require(all(i <= phase or not step[0] for i, step in steps.items()),
                "later API reported in a partial snapshot")
        if missing is not None:
            require(all(not steps[i][0] for i in range(missing+1, 13)),
                    "non-contiguous partial snapshot")
        if failure is not None:
            require(all(not steps[i][0] or 3 < failure < 11 and i == 11
                        for i in range(failure+1, 13)), "partial snapshot spliced after an API failure")
        require(recorded_fault in (0, failure), "partial snapshot has conflicting failure")
    first = failure or missing
    if first_byte_mismatch is not None and (first is None or first_byte_mismatch < first):
        first = first_byte_mismatch
    return {"phase": PHASES[phase], "confirmed_call_prefix": [PHASES[i] for i in passed],
            "first_unmet_probe_step": PHASES[first] if first else (
                "complete_snapshot" if phase != 14 else None),
            "first_mismatching_byte_control": PHASES.get(first_byte_mismatch),
            "observations": observed_reads, "observation_complete": phase == 14,
            "app_contract_and_bytes_match": phase == 14 and not first,
            "cleanup": {"rom_close_attempted": steps[11][0], "rom_close_succeeded": steps[11][1]},
            "recorded_errors": {k: row[k] for k in (
                "attributes_error", "open_error", "size_error", "close_error", "missing_error",
                "missing_close_error") if row[k] != UNSET}}


def assess(meta, raw_log, frame, references):
    scope, nonce, w32a = observe_binding(meta, raw_log, frame)
    row, samples = layout(frame)
    actual = f"{row['nonce_hi']:08x}{row['nonce_lo']:08x}"
    require(actual == nonce, "snapshot nonce does not belong to this observation")
    app = analyze_app(row, samples, references)
    state = "pending_probe_evidence"
    if app["app_contract_and_bytes_match"]:
        state = ({"synthetic": "synthetic_control_only", "host_only": "offline_control_only"}.get(scope)
                 or ("requires_independent_review" if w32a else "pending_live_dispatch_evidence"))
    return {"schema": "omega-007-rom-observation-review-v1", "base": BASE,
            "stock_reference_receipt_sha256": PIN_006,
            "state": state, "scope": scope, "source_path": PATH, "release": "NO_GO",
            "accepted_gate_01": False, "authenticated_native_session": False,
            "operator_claimed_w32a_marker": w32a, **app}


def main():
    p = ArgumentParser(description=__doc__)
    for name in ("meta", "raw-log", "snapshot", "reference-receipt", "first-range", "packet"):
        p.add_argument("--" + name, type=Path, required=True)
    a = p.parse_args()
    try:
        expected = stock_reference(bounded(a.reference_receipt, 65536),
                                   bounded(a.first_range, COUNT), bounded(a.packet, FILE_SIZE + 1))
        out = assess(load_json(bounded(a.meta, 65536)), bounded(a.raw_log, 4 * 1024 * 1024),
                     bounded(a.snapshot, FRAME_SIZE), expected)
    except (ValueError, OSError, RecursionError) as exc:
        p.exit(2, f"observation excluded: {exc}\n")
    print(json.dumps(out, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
