#!/usr/bin/env python3
"""Boot ordinary read-only SH-4 optical I/O and pass only its actual FEA bytes to stock leaves."""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import contextmanager
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import time

BASE = "ba7a065e29b121d5e3042fecd96a658ebe558119"
TREE = Path("research/omega-native-open-blocker-001")
HERE = Path(__file__).resolve().parent
MEDIA = (281_085_952, "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd")
BIN = {
    "usr/bin/qemu-system-sh4": "ed81093a5dd25410ee2afbeb39dd6ace2699752316879383835c2b5eb2afeecd",
    "usr/bin/sh4-linux-gnu-as": "f04bd9ca808704c0a4a53294430ae80457276d57502aa8c55d010971b406543e",
    "usr/bin/sh4-linux-gnu-ld": "85db582f731e236d6668ed6e03c7830e05612e6ab30208b907b686ec2a8c6ac1",
    "usr/bin/sh4-linux-gnu-objcopy": "193a64550eaf1488ef19a02c9c1c4899f6c699b4caa7d84ed540c72d82f67f08",
}
CC = {
    "usr/bin/sh4-linux-gnu-gcc-14": "3e84fa1bd4dc35ffab8f584ea5d5146757fee4261e14bbfff7136fb7875edcf7",
    "usr/libexec/gcc-cross/sh4-linux-gnu/14/cc1": "b842940b5207f2dcdbb18b821dfcf0279e5673fda99fc48ab6face6d7045aa25",
}
EMU_HELPER = "genesis_002/emulation.py"
ISO_HELPER = "omega_absolute_010/atlas-storage/optical_extent_010.py"
ISO_SMALL = "genesis_001/physical_witness.py"
NATIVE_HELPER = "genesis_001/native_physical.py"
OPTICAL_EVIDENCE = "omega_absolute_009/atlas/ORIGINAL-SHARED-PLANE-009.json"
PIN_HELPERS = (EMU_HELPER, ISO_HELPER, ISO_SMALL, NATIVE_HELPER, OPTICAL_EVIDENCE)
S = 2048
NAMES = ("ZONE.CFG", "BNLZ.MP0", "BNLZ.PDX", "BNLZ.FEA")
ROLES = dict(enumerate(NAMES)) | {32: "directory-discovery", 33: "reopen-directory"}
RESULT, POOL, RAW = 0x0C008000, 0x0C010000, 0x0C018000
MAGIC, DONE = 0x31334F47, 0x21444E45
H = """magic phase failed done volume ntrace data_phases signature
empty_status empty_sense after_insert last_status pvd svd terminator sector_limit
nwindow cursor_controls seek_zero_reads negative_path wrong_namespace reopen_equal
fea_at fea_logical fea_rows fea_stored raw_lba raw_blocks
last_packet_stage file_lookup_count directory_sectors pad""".split()
RESULT_WORDS = 32 + 8 + 4 * 4 + 10 * 5 + 128 * 3
CC_ARGS = """-ml -m4-nofpu -Os -ffreestanding -fno-builtin -fno-stack-protector
-fno-pic -fno-pie -fno-ident -fno-asynchronous-unwind-tables
-fno-unwind-tables -Wall -Wextra -Werror -S""".split()


def need(value, why):
    if not value:
        raise ValueError(why)


def digest(path):
    with Path(path).open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def hx(data):
    return sha256(data).hexdigest()


def media_pin(path):
    need(path.is_file() and path.stat().st_size == MEDIA[0] and digest(path) == MEDIA[1],
         "exact read-only CD_7184 BeNeLux required; alternate/author media refused")


def stage_pin(repo):
    stage = repo / TREE
    for helper in PIN_HELPERS:
        stored = subprocess.check_output(["git", "-C", repo, "show", f"{BASE}:{TREE}/{helper}"])
        need(stored == (stage / helper).read_bytes(), f"baseline helper changed: {helper}")
    return stage


def build(t, c, work):
    for base, named in ((t, BIN), (c, CC)):
        for rel, expected in named.items():
            need(digest(base / rel) == expected, f"wrong toolchain binary: {rel}")
    # Only extracted known libraries are needed by this QEMU installation.
    env = os.environ.copy()
    env["LD_LIBRARY_PATH"] = ":".join(str(t / a) for a in
                                      ("usr/lib/x86_64-linux-gnu", "lib/x86_64-linux-gnu"))
    cc = c / "usr/bin/sh4-linux-gnu-gcc-14"
    b = t / "usr/bin"
    gcc_script, start_obj, body_obj, elf, text = (
        work / i for i in ("body.s", "start.o", "body.o", "guest.elf", "guest.bin"))
    steps = (
        (cc, *CC_ARGS, HERE / "guest_optical_013.c", "-o", gcc_script),
        (b / "sh4-linux-gnu-as", "-little", "--isa=sh4",
         HERE / "guest_optical_013_start.S", "-o", start_obj),
        (b / "sh4-linux-gnu-as", "-little", "--isa=sh4", gcc_script, "-o", body_obj),
        (b / "sh4-linux-gnu-ld", "-EL", "-T", HERE / "guest_optical_013.ld",
         start_obj, body_obj, "-o", elf),
        (b / "sh4-linux-gnu-objcopy", "-O", "binary", "-j", ".text", elf, text),
    )
    for command in steps:
        subprocess.run(command, env=env, check=True)
    code = text.read_bytes()
    need(0 < len(code) < 16384, "unexpected single freestanding author code extent")
    flash = work / "ordinary-optical-test.pflash"
    flash.write_bytes(code.ljust(16 * 1024 * 1024, b"\xff"))
    return flash, dict(sha256=hx(code), bytes=len(code)), env


def unpack_result(raw):
    need(len(raw) == RESULT_WORDS * 4, "unexpected guest result size")
    words = struct.unpack(f"<{RESULT_WORDS}I", raw)
    header = dict(zip(H, words[:32], strict=True))
    ntrace, nwindow = header["ntrace"], header["nwindow"]
    need(0 <= ntrace <= 128 and 0 <= nwindow <= 10, "guest result count outside schema")
    return (header, [list(words[32+i:36+i]) for i in (0, 4)],
            [list(words[40+i:44+i]) for i in range(0, 16, 4)],
            [list(words[56+i:61+i]) for i in range(0, 5*nwindow, 5)],
            [list(words[106+i:109+i]) for i in range(0, 3*ntrace, 3)])


@contextmanager
def boot(t, flash, env, orig, first, qmp, work):
    q = t / "usr/bin/qemu-system-sh4"
    boot_list = [q, "-M", "r2d", "-nodefaults", "-nic", "none", "-display", "none",
                 "-monitor", "none", "-serial", "none", "-S", "-qmp", "stdio",
                 "-L", t / "usr/share/qemu"]
    opts = "format=raw,readonly=on,file="
    escape = lambda p: str(p).replace(",", ",,")
    err = work / ("mounted.stderr" if first else "empty.stderr")
    cd = "if=ide,index=0,media=cdrom" + ("," + opts + escape(orig) if first else "")
    with err.open("wb") as f:
        p = subprocess.Popen(
            [*boot_list, "-drive", "if=pflash,index=0," + opts + escape(flash), "-drive", cd],
            env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=f)
    try:
        with qmp(p) as m:
            yield m
    except (ValueError, RuntimeError, TimeoutError) as exc:
        raise RuntimeError(f"{exc}; QEMU diagnostics: {err.read_text()}") from exc
    finally:
        p.terminate()
        try:
            p.wait(3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def guest(t, flash, env, orig, first, qmp, work):
    with boot(t, flash, env, orig, first, qmp, work) as m:
        def slot():
            return next(r for r in m.do("query-block") if r["device"] == "ide0-cd0")
        def stats():
            return next(r["stats"] for r in m.do("query-blockstats") if r["device"] == "ide0-cd0")
        initial, opt = m.pc(), slot()
        need(initial == "0xa0000000" and bool(opt.get("inserted")) == first, "not bare reset")
        trace_tmp = work / "guest-memory.tmp"
        inserted = first
        empty = None
        m.do("cont")
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            head = dict(zip(H, struct.unpack("<32I", m.dump(RESULT, 128, trace_tmp)), strict=True))
            if head["done"] == DONE:
                break
            if not inserted and head["phase"] == 42:
                b = stats()
                need(head["magic"] == MAGIC and not head["ntrace"] and not head["nwindow"]
                     and head["empty_sense"] == 0x023A00 and head["empty_status"] & 1
                     and not b["rd_bytes"] and not b["rd_operations"] and not b["wr_bytes"]
                     and not slot().get("inserted"), "wrong real-media negative")
                empty = dict(status=head["empty_status"], sense_key_asc_ascq=[2, 58, 0],
                             completed_sector_reads=0, completed_file_reads=0, backend_read_bytes=0)
                m.do("blockdev-change-medium", id=opt["qdev"], filename=str(orig), format="raw",
                     **{"read-only-mode": "read-only"})
                inserted = True
            time.sleep(0.02)
        else:
            raise TimeoutError(f"guest timeout: {head!r}; PC={m.pc()}")
        m.do("stop")
        result = unpack_result(m.dump(RESULT, RESULT_WORDS * 4, trace_tmp))
        h = result[0]
        need(h["magic"] == MAGIC and h["phase"] == 100 and h["failed"] == 0 and inserted,
             f"ordinary guest did not complete: {h}")
        need((h["after_insert"] == 1 and empty is not None) if not first else
             (h["after_insert"] == 0 and h["empty_status"] == h["empty_sense"] == 0),
             "reset/insertion contrast changed")
        need(1 <= h["raw_blocks"] <= 16, "invalid guest transport extent")
        pio = stats()
        medium = slot()["inserted"]
        need(medium["ro"] and medium["image"]["virtual-size"] == MEDIA[0]
             and pio["rd_bytes"] == h["data_phases"] * 2048
             and pio["rd_operations"] == h["data_phases"]
             and pio["wr_bytes"] == pio["wr_operations"] == 0,
             "device counters or read-only medium disagree with guest")
        byte_pool = m.dump(POOL, 16384, trace_tmp)
        raw_sectors = m.dump(RAW, h["raw_blocks"] * S, trace_tmp)
        return dict(cpu_initial_pc=initial, medium_initially_present=first,
                    empty_before_insert=empty, medium_readonly=True,
                    backend_read_bytes=pio["rd_bytes"], backend_write_bytes=pio["wr_bytes"],
                    backend_read_operations=pio["rd_operations"]), result, byte_pool, raw_sectors


def independent_joliet(host):
    # Read the reference medium from an independent host FD. Neither this
    # reader nor its decoded extents are connected to the QEMU guest inputs.
    svd = host.read(17*S, S)
    need(svd[:7] == b"\x02CD001\x01" and svd[88:91] == b"%/E",
         "independent Joliet descriptor does not match")
    def ext(data):
        return struct.unpack_from("<I", data, 2)[0], struct.unpack_from("<I", data, 10)[0]

    def names(pair):
        start, length = pair
        data = host.read(start*S, length)
        items = {}
        for sec in range(0, length, S):
            ix, end = sec, min(sec+S, length)
            while ix < end and data[ix]:
                n = data[ix]
                need(n >= 34 and ix+n <= end, "independent Joliet directory record extent")
                raw = data[ix:ix+n]
                tag = raw[33:33+raw[32]]
                if tag not in (b"\0", b"\x01"):
                    name = tag.decode("utf-16-be").removesuffix(";1")
                    need(name not in items, "duplicate independent Joliet directory name")
                    items[name] = ext(raw)
                ix += n
        return items

    root = ext(svd[156:190])
    db = names(root)["DB"]
    return [*root, *db], names(db)


def compare_host(host, run):
    observed, result, pool, raw = run
    h, roots, fs, windows, trace = result
    db = host.entries(host.root)["DB"]
    keys = host.entries(db)
    reference_root, reference_files = independent_joliet(host)
    need(roots == [[*host.root[1:3], *db[1:3]], reference_root]
         and roots[0] != roots[1] and "NO013.DAT" not in keys
         and "NO013.DAT" not in reference_files, "optical namespace comparison differs")
    need((h["pvd"], h["svd"], h["terminator"], h["volume"], h["sector_limit"]) ==
         (16, 17, 18, MEDIA[0]//S, S), "descriptor or capacity disagreement")
    need((h["signature"], h["cursor_controls"], h["seek_zero_reads"],
          h["negative_path"], h["reopen_equal"]) == (0xEB14, 3, 1, 2, 1),
         "cursor or path contrast missing")
    observed["files"] = []
    for name, (lba, size, lba2, size2) in zip(NAMES, fs, strict=True):
        need([lba, size] == [lba2, size2] == list(keys[name][1:3]) == list(reference_files[name]),
             "file extent differs from independent namespace")
        observed["files"].append(dict(name=name, path="/DB/"+name, primary=dict(lba=lba, bytes=size),
                                      joliet=dict(lba=lba2, bytes=size2)))
    cfg, mp0, pdx, fea = (x[1] for x in fs)
    header = host.file(keys["BNLZ.FEA"], 0, 404)
    catalog, = struct.unpack_from(">I", header, 100+76+72)
    dir_at = catalog + 53586*10
    at, ln, count, end = struct.unpack(">IIHI", host.file(keys["BNLZ.FEA"], dir_at, 14))
    desired = [
        [0, 0, 192, cfg, 0], [0, 0, 192, cfg, 256],
        [1, 0, 96, 96, 512], [1, 2047, 23, 23, 640],
        [1, mp0-13, 29, 13, 704],
        [2, 0, 188, 188, 768], [2, 4093, 29, 29, 992],
        [3, 0, 404, 404, 1024], [3, dir_at, 14, 14, 1536],
        [3, at, end-at, end-at, 4096],
    ]
    need(windows == desired and (h["fea_at"], h["fea_logical"], h["fea_rows"], h["fea_stored"]) ==
         (at, ln, count, end-at), "guest did not resolve the expected by-name windows")
    observed["windows"] = []
    for name_id, pos, asked, got, dest in windows:
        name = NAMES[name_id]
        b = pool[dest:dest+got]
        need(got <= asked and pos+got <= fs[name_id][1]
             and b == host.file(keys[name], pos, got), f"guest {name}+{pos} differs from host oracle")
        observed["windows"].append(dict(name=name, path="/DB/"+name, offset=pos, requested=asked,
                                        read=got, sha256=hx(b)))
    need(pool[0:cfg] == pool[256:256+cfg] and pool[:cfg].split()[-1][15:16] == b"3",
         "same-file reopen or required FEA mode changed")
    expected_raw = list(range(h["raw_lba"], h["raw_lba"]+h["raw_blocks"]))
    need(expected_raw and trace[-len(expected_raw):] == [[lba, 3, 4] for lba in expected_raw]
         and raw == host.read(h["raw_lba"]*S, len(raw))
         and h["data_phases"] == sum(row[2] for row in trace)
         and all(16 <= lba < h["volume"] and role in ROLES and phases in (1, 4)
                 for lba, role, phases in trace), "guest source sector trace differs from read-only oracle")
    observed.update(guest_read10_sectors=len(trace), guest_data_phases=h["data_phases"],
                    sector_transfer_bytes=len(trace)*S, root_and_db=roots,
                    absent_name_misses=2, reopened_read_matches=True, eof_returns_no_bytes=True,
                    past_eof_seek_rejected=True, closed_cursor_read_rejected=True,
                    negative_cursor_attempts_performed_no_sector_reads=True,
                    file_window_bytes=sum(row["read"] for row in observed["windows"]),
                    pio_trace=[dict(lba=lba, role=ROLES[role], data_phases=phases)
                               for lba, role, phases in trace])
    return observed


def stock_handoff(stage, host, run, decoded, modules, compiled):
    from optical_extent_010 import Extent, cdfs_read, inflate_with_native_provenance
    from native_physical import vm_support
    # The same workflow's extracted normal navigation module is checked even
    # though the byte-identical execution slices are independently decoded
    # below from the pinned addressed ROM rather than imported from this file.
    expected = "91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9"
    need(digest(modules/"NavigationRem.dll"/"section_0.bin") == expected, "wrong supplied extracted module")
    make_cdfs, decoder, unpack, _, out, stack = vm_support(stage, stage/"one_road", decoded)
    _, result, pool, actual_sectors = run
    h, _, fs, _, _ = result
    lba, size = fs[3][:2]
    at, stored, logical = h["fea_at"], h["fea_stored"], h["fea_logical"]
    served = []
    def only_guest(request_first, request_blocks, label):
        need(not served and (request_first, request_blocks) == (h["raw_lba"], h["raw_blocks"]),
             "stock request cannot be served by the captured guest sectors")
        served.append((request_first, request_blocks, label))
        return actual_sectors
    entry = Extent("BNLZ.FEA", lba, size, False)
    # Wrong selection amounts to a different real sector request. No mutated
    # file bytes are passed to stock ROM functions and no host fallback exists.
    changed_position = max(0, (at//S-1)*S)
    try:
        cdfs_read(make_cdfs, out, stack, only_guest, host, entry, changed_position, stored,
                  "outside actual guest span")
    except ValueError as exc:
        need("cannot be served by the captured guest sectors" in str(exc) and not served,
             "wrong-span control stopped for a different reason")
    else:
        raise ValueError("wrong stock window unexpectedly found guest bytes")
    packed, copy = cdfs_read(make_cdfs, out, stack, only_guest, host, entry, at, stored,
                            "actual by-name read FEA body")
    need(len(served) == 1 and packed == pool[4096:4096+stored] and
         compiled["windows"][-1]["sha256"] == hx(packed), "stock copy did not receive actual guest bytes")
    native, receipt = inflate_with_native_provenance(decoder, unpack, out, stack, packed, logical)
    old = json.loads((stage/OPTICAL_EVIDENCE).read_bytes())["source"]
    need((old["level"], old["cell"], old["source_records"]) == (1, 53586, h["fea_rows"])
         and old["native_cell"]["output_sha256"] == hx(native)
         and old["native_cell"]["packed_sha256"] == hx(packed),
         "native output differs from canonical FEA control")
    return dict(level=1, directory_ordinal=53586, source_records_declared=h["fea_rows"],
                read_from_guest_memory_only=True, source_lba=h["raw_lba"],
                source_blocks=h["raw_blocks"], guest_sector_sha256=hx(actual_sectors),
                stock_window_and_copy=copy, packed_bytes=stored, packed_sha256=hx(packed),
                native_inflate=receipt, inflated_bytes=logical, inflated_sha256=hx(native),
                manifests_and_native_actual_output_match=True,
                outside_captured_sector_window_rejected=True)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("repo", "original", "toolchain-root", "sh4cc-root", "decoded", "modules"):
        p.add_argument("--"+name, type=Path, required=True)
    args = p.parse_args(argv)
    original = args.original.resolve()
    media_pin(original)
    stage = stage_pin(args.repo.resolve())
    sys.path[:0] = [str(stage/"omega_absolute_010/atlas-storage"), str(stage/"genesis_001")]
    from physical_witness import StockISO
    qmp = runpy.run_path(str(stage/EMU_HELPER))["QMP"]
    with tempfile.TemporaryDirectory(prefix="o13-guest-optical-") as td, original.open("rb") as f:
        work = Path(td)
        oracle = StockISO(f)
        t, c = args.toolchain_root.resolve(), args.sh4cc_root.resolve()
        flash, build_manifest, env = build(t, c, work)
        normal = guest(t, flash, env, original, True, qmp, work)
        recovery = guest(t, flash, env, original, False, qmp, work)
        left, right = compare_host(oracle, normal), compare_host(oracle, recovery)
        shared = ("files", "windows", "pio_trace", "guest_read10_sectors", "guest_data_phases")
        need(all(left[k] == right[k] for k in shared) and normal[3] == recovery[3],
             "fresh read after real virtual insertion changed")
        handoff = stock_handoff(stage, oracle, normal, args.decoded, args.modules, left)
        again = stock_handoff(stage, oracle, recovery, args.decoded, args.modules, right)
        need(handoff == again, "actual native leaves produced different recovery bytes")
    media_pin(original)
    return dict(schema="omega013-guest-optical-component-v1", status="BLOCKER 001 / NO_GO",
                evidence_level="authored cold SH-4 guest plus detached stock CDFS/DEFLATE leaves",
                prior_commit=BASE, original_media=dict(bytes=MEDIA[0], sha256=MEDIA[1]),
                qemu_sha256=next(iter(BIN.values())), guest_build=build_manifest,
                guest_initial_mounted=left, guest_empty_then_insert=right,
                stock_fea_handoff=handoff, same_session_insert_without_cpu_state_injection=True,
                original_untouched=True, oem_cdfs_mounted=False, live_windows_ce=False,
                live_w32a_descriptor=False, live_atlas=False, new_acceptance_criteria=[])


if __name__ == "__main__":
    try:
        print(json.dumps(main(), ensure_ascii=False, indent=2, sort_keys=True))
    except (ValueError, RuntimeError, TimeoutError) as exc:
        sys.exit(str(exc))
