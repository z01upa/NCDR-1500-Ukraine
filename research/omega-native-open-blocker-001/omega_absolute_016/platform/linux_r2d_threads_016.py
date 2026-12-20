#!/usr/bin/env python3
"""Cold-boot test of stock Linux guest thread preemption and futex timing on R2D."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import sys
import tempfile
import time

BASE = "1d0c3bd4f7d58ca0e9b35afd0eaf8d378a296880"
RELEASE = "BLOCKER 001 / NO_GO"
HERE = Path(__file__).resolve().parent
AREA = Path("research/omega-native-open-blocker-001")
PINS = {
    "kernel": "29d9b2aba604a0f53a5dc3b5d0f2b8e35d497de1129f8ee5139eb6fdf0db692f",
    "10.0.13": "ed81093a5dd25410ee2afbeb39dd6ace2699752316879383835c2b5eb2afeecd",
    "11.1.4": "2b803ed06db66d7525a935561c2e894a1d99e4c014b563b71e0cf5bedd41487a",
    "gcc": "3e84fa1bd4dc35ffab8f584ea5d5146757fee4261e14bbfff7136fb7875edcf7",
    "cc1": "b842940b5207f2dcdbb18b821dfcf0279e5673fda99fc48ab6face6d7045aa25",
    "as": "f04bd9ca808704c0a4a53294430ae80457276d57502aa8c55d010971b406543e",
    "ld": "85db582f731e236d6668ed6e03c7830e05612e6ab30208b907b686ec2a8c6ac1",
    "objdump": "f9a6a7f7da64c353da0fc1468b50f953b5b368af032a3972b35e17a4ef215512",
}
SOURCES = ("linux_threads_016.c", "linux_threads_016_start.S", "linux_r2d_threads_016.py")
HISTORY = {
    "genesis_001/README.uk.md": "immutable OEM references, not a live handle",
    "genesis_002/filesys.lifecycle.json": "detached FILESYS and distinct CDFS/HFSD path",
    "genesis_003/r2d_board_map.json": "R2D board map differs from NCDR hardware contract",
    "genesis_003/qemu_source_contract.json": "generic peripherals and observed omissions",
    "omega_absolute_005/QEMU-11.2-CE-AUDIT.json": "source/version number is not OEM compatibility",
    "omega_absolute_006/ROM-REFERENCE.json": "reference bytes independent of guest reads",
    "omega_absolute_007/native-rom/ROM-PROBE-OFFLINE.json": "offline ABI/preflight is not service readiness",
    "omega_absolute_008/system-storage/STOCK-STORAGE-008.json": "local metadata, not a real live handle",
    "omega_absolute_009/system-storage/STORAGE-CHAIN-009.json": "ROMHDR/arena and bounded name selection",
    "omega_absolute_010/system-core/QEMU-CORE-010.json": "highest isolated OEM scheduler/current TID observation",
    "omega_absolute_011/sh4/SH4-CONFORMANCE-011.json": "separate arithmetic experiment, no OEM diagnosis",
    "omega_absolute_012/sh4/MACW-BACKPORTS-012.json": "separate arithmetic experiment, no OEM diagnosis",
    "omega_absolute_013/sh4/FPU-COMPARISON-013.json": "detached FPU control",
    "omega_absolute_013/storage/OPTICAL-GUEST-013.json": "author optical reader, not OEM filesystem",
    "omega_absolute_014/sh4/SH4-CONTEXT-COMPARISON-014.json": "cooperative userspace context is not preemption",
    "omega_absolute_014/storage/OPTICAL-MEDIA-GENERATION-014.json": "author media generation, not CDFS",
    "omega_absolute_015/system/LINUX-R2D-FILE-015.json": "stock Linux VFS and process lifecycle control",
    "omega_absolute_015/navigation/NAV-RETAINED-ROUTE-015.json": "stopped before first provider dependency",
}
READY = {
    "linux_r2d_vfs": "confirmed_in_015_not_replayed_as_new_work",
    "linux_r2d_threads": "confirmed_by_this_fixture_only",
    "oem_board_reset_handoff": "unproven",
    "oem_kernel_first_process_thread": "isolated_historical_010_only",
    "oem_kernel_exception_cause": "unresolved",
    "oem_continuous_scheduler_and_sync": "unconfirmed",
    "FILESYS": "unconfirmed",
    "W32A": "unconfirmed",
    "W32H": "unconfirmed",
    "oem_rom_handle_and_reads": "unconfirmed",
    "CDFS": "unconfirmed",
    "Data_Manager": "unconfirmed",
    "Atlas": "unconfirmed",
    "full_RouteCalculation": "unconfirmed",
    "physical": "not_run",
}
SEQ = (("I", 5), ("T", 12), ("T", 12), ("S", 4),
       ("F", 9), ("F", 9), ("F", 9), ("DONE", 1))


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def checked(path, name):
    need(file_sha(path) == PINS[name], "changed pinned public input " + name)
    return path


def cmd(*argv, env=None, cwd=None):
    proc = subprocess.run(argv, cwd=cwd, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=25)
    need(proc.returncode == 0, f"{Path(argv[0]).name} failed: " +
         proc.stderr.decode(errors="replace")[-1400:])
    return proc.stdout


def historical(repo):
    ref = cmd("git", "-C", repo, "rev-parse", "HEAD").decode("ascii").strip()
    need(ref == BASE, "wrong immutable OMEGA 015 checkout")
    return {name: {"scope": scope, "sha256": digest(cmd(
                    "git", "-C", repo, "show", f"{BASE}:{AREA / name}"))}
            for name, scope in sorted(HISTORY.items())}


def newc(program, fixture):
    need(fixture in (b"P", b"N"), "test input must be one authored case byte")
    image = bytearray()
    for i, (name, data, mode, links, major, minor) in enumerate((
        (".", b"", 0o40755, 2, 0, 0),
        ("dev", b"", 0o40755, 2, 0, 0),
        ("dev/console", b"", 0o20600, 1, 5, 1),
        ("init", program, 0o100755, 1, 0, 0),
        ("fixture.bin", fixture, 0o100444, 1, 0, 0),
        ("TRAILER!!!", b"", 0, 1, 0, 0),
    ), start=1):
        name = name.encode("ascii")+b"\0"
        fields = (i, mode, 0, 0, links, 0, len(data), 0, 0, major, minor, len(name), 0)
        image += b"070701" + "".join(f"{v:08x}" for v in fields).encode("ascii") + name
        image += bytes(-len(image) % 4)
        image += data
        image += bytes(-len(image) % 4)
    return bytes(image)


def signed(field):
    n = int(field, 16)
    return n if n < 0x80000000 else n-0x100000000


def signed_rows(trace):
    lines = trace.replace(b"\r\n", b"\n").splitlines()
    need(b"Kernel panic" not in trace, "guest panic, not an observation")
    rows = [line for line in lines if line.startswith(b"O16:")]
    need(rows[:1] == [b"O16:K Linux 5.15.18 sh4a"], "missing/incorrect kernel uname row")
    need(len(rows) == len(SEQ)+1, "partial or extra guest observations")
    values = []
    for row, (tag, width) in zip(rows[1:], SEQ, strict=True):
        fields = row.split(b" ")
        need(len(fields) == width+1 and fields[0] == b"O16:"+tag.encode() and
             all(re.fullmatch(rb"[0-9a-f]{8}", n) for n in fields[1:]),
             "invalid guest observation " + tag)
        values.append(list(map(signed, fields[1:])))
    return values


def oracle(trace, wrong):
    """Check real identities, peer progress, returns, and no cross-round leak."""
    init, thread_a, thread_b, slots, *tail = signed_rows(trace)
    futex_rows, end = tail[:-1], tail[-1]
    need(init == [1, 1, 1, 1 if wrong else -1, -11] and end == [1],
         "unexpected start/case or wrong-expected-value behavior")
    tids = []
    switches = 0
    for role, row in enumerate((thread_a, thread_b)):
        i, tid, parent_tid, entered_tid, guest_stored_tid, pid, mask, invol,            stack, joined, cleared, error = row
        need(i == role and 1 < tid and tid == parent_tid == entered_tid == guest_stored_tid and
             (pid, mask, stack, joined, cleared, error) == (1, 1, 1, 0, 0, 0),
             "real worker lifecycle, affinity, stack or identity mismatch")
        need(invol >= 0, "invalid involuntary context-switch counter delta")
        tids.append(tid)
        switches += invol
    need(tids[0] != tids[1] and switches > 0 and slots == [1,1,1,1],
         "no actual single-vCPU peer progress and displacement witness")
    normalized = []
    for i, row in enumerate(futex_rows):
        expired = wrong and i == 1
        waiting, waking = (-110,0) if expired else (0,1)
        need(row == [i, i%2, waiting, waking, 1, 97+i, 141+i, 999, 999],
             f"wrong wait/wake behavior, key alias, or nonempty unused cells in round {i}")
        normalized.append({"round": i, "waiting_role": i%2, "waking_role": (i+1)%2,
                           "wait_result": row[2], "wake_result": row[3],
                           "voluntary_switch_in_wait": bool(row[4]),
                           "unchanged_channel_words": row[5:7]})
    # Concrete kernel IDs and exact timing-dependent counters stay in private
    # UART. They were validated first, not assumed constant for provenance.
    return {"kernel_release": "5.15.18", "kernel_machine": "sh4a",
            "single_cpu_affinity": True, "worker_tids_distinct": True,
            "task_lifecycle": [{"role": r, "tgid_matches_init": True,
                                "clone_parent_child_gettid_agree": True,
                                "private_stack_guard_preserved": True,
                                "linux_cleared_child_tid": True} for r in range(2)],
            "involuntary_switches_nonzero": True, "no_syscall_peer_cells": slots,
            "wrong_expected_value_result": init[4], "futex_rounds": normalized}


def negative_delta(positive, negative):
    p = positive["futex_rounds"]
    n = negative["futex_rounds"]
    need(p[:1] == n[:1] and p[2:] == n[2:], "intervention leaked to another round")
    delta = {k: [p[1][k], n[1][k]] for k in p[1] if p[1][k] != n[1][k]}
    need(delta == {"wait_result": [0,-110], "wake_result": [1,0]},
         "wrong-key intervention is not causal")
    need({k:v for k,v in positive.items() if k!="futex_rounds"} ==
         {k:v for k,v in negative.items() if k!="futex_rounds"}, "outside-round state changed")
    return delta


def no_yield_instructions(disasm):
    m = re.search(rb"(?m)^([0-9a-f]+) <spin_phase>:$", disasm)
    need(m is not None, "no spin_phase in compiled SH ELF")
    base = int(m[1], 16)
    rows = re.findall(rb"(?m)^ +([0-9a-f]+):\t(?:[0-9a-f]{2} ){1}[0-9a-f]{2}\s+([a-z.]+)([^\r\n]*)$", disasm)
    need(len(rows) == 44 and
         [int(addr, 16)-base for addr,_,_ in rows] == list(range(0, 88, 2)),
         "unexpected extent of no-yield assembled window")
    allowed = {b"tst", b"bf", b"mov", b"mov.l", b"dt", b"bra", b"nop", b"rts"}
    for _, op, arg in rows:
        need(op in allowed, "nonordinary instruction in no-yield assembled window")
        if op in (b"bf", b"bra"):
            target = re.fullmatch(rb"\s*([0-9a-f]+) <spin_phase(?:\+0x[0-9a-f]+)?>\s*", arg)
            need(target is not None and 0 <= int(target[1],16)-base < 88,
                 "branch left no-yield assembled window")
    return {"instructions": len(rows), "control_transfers_inside_window_or_return": True,
            "syscall_or_call_instructions": 0}


def build(root, cross, base_env, tmp):
    gcc = checked(cross/"usr/bin/sh4-linux-gnu-gcc-14", "gcc")
    checked(cross/"usr/libexec/gcc-cross/sh4-linux-gnu/14/cc1", "cc1")
    assembler, linker, inspect = [
        checked(root/f"usr/bin/sh4-linux-gnu-{name}", name)
        for name in ("as","ld","objdump")
    ]
    cmd(gcc, "-S", "-m4-nofpu", "-ml", "-O2", "-ffreestanding", "-fno-builtin",
        "-fno-pic", "-fno-pie", "-fno-stack-protector", "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables", "-fno-ident", "-Wall", "-Wextra", "-Werror",
        HERE/SOURCES[0], "-o", "threads.s", cwd=tmp, env=base_env)
    cmd(assembler, "-little", "--isa=sh4", "threads.s", "-o", "threads.o",
        cwd=tmp, env=base_env)
    cmd(assembler, "-little", "--isa=sh4", HERE/SOURCES[1], "-o", "entry.o",
        cwd=tmp, env=base_env)
    cmd(linker, "-EL", "-e", "_start", "--build-id=none", "entry.o", "threads.o",
        "-o", "init", cwd=tmp, env=base_env)
    elf = (tmp/"init").read_bytes()
    need(elf[:6] == b"\x7fELF\x01\x01" and elf[16:20] == b"\x02\x00\x2a\x00" and
         len(elf) < 65536, "unexpected authored SH4 ELF header")
    audit = no_yield_instructions(cmd(inspect,"-d","--disassemble=spin_phase","init",
                                      cwd=tmp, env=base_env))
    return elf, audit


def run_vm(qemu, kernel, data, env, tmp, initramfs):
    initrd = tmp/"guest.cpio"
    initrd.write_bytes(initramfs)
    args = [qemu,"-L",data,"-machine","r2d","-cpu","sh7785","-accel","tcg,thread=single",
            "-smp","1","-nodefaults","-display","none","-nic","none","-serial","null",
            "-serial","stdio","-monitor","none","-no-reboot","-kernel",kernel,
            "-initrd",initrd,"-append","printk.time=0 console=ttySC1 rdinit=/init loglevel=5 panic=1"]
    end = time.monotonic()+32
    out = bytearray()
    with subprocess.Popen(args,cwd=tmp,env=env,stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE,stderr=subprocess.STDOUT) as proc:
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout,selectors.EVENT_READ)
                while time.monotonic() < end and len(out)<16384:
                    if not sel.select(max(0,end-time.monotonic())):
                        break
                    more = os.read(proc.stdout.fileno(),4096)
                    if not more:
                        break
                    out += more
                    if re.search(rb"(?m)^O16:FAIL [^\r\n]+\r?\n",out):
                        break
                    if re.search(rb"(?m)^O16:DONE 00000001\r?\n",out):
                        return bytes(out)
            raise ValueError("missing complete guest witness:\n"+out.decode(errors="replace")[-3000:])
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def run(args):
    history = historical(args.repo)
    kernel = checked(args.kernel, "kernel")
    root, alt, cross = args.toolchain_root, args.comparison_root, args.sh4cc_root
    shared_lib = Path("usr/lib/x86_64-linux-gnu")
    base_env = dict(os.environ, LD_LIBRARY_PATH=str(root/shared_lib), LC_ALL="C", TZ="UTC")
    by_version = {}
    programs = set()
    reference = None
    audit_ref = None
    for tag, tree in (("10.0.13",root),("11.1.4",alt)):
        qemu = checked(tree/"usr/bin/qemu-system-sh4", tag)
        env = dict(base_env, LD_LIBRARY_PATH=f"{tree/shared_lib}:{root/shared_lib}")
        version = cmd(qemu,"--version",env=env).decode("ascii").splitlines()[0]
        need(f"version {tag} " in version, "wrong QEMU version banner")
        cases = {}
        for name, token in (("matching_key",b"P"),("wrong_middle_key",b"N")):
            with tempfile.TemporaryDirectory(prefix="o16-thread-") as d:
                temp = Path(d)
                elf, audit = build(root,cross,base_env,temp)
                if audit_ref is not None:
                    need(audit == audit_ref, "compiled window changed across fresh runs")
                audit_ref = audit
                programs.add(digest(elf))
                fs = newc(elf,token)
                raw = run_vm(qemu,kernel,tree/"usr/share/qemu",env,temp,fs)
                if args.trace_dir is not None:
                    (args.trace_dir/f"qemu-{tag}-{name}.log").write_bytes(raw)
                cases[name] = oracle(raw, token==b"N")
                cases[name]["case_byte_sha256"] = digest(token)
                cases[name]["built_initramfs_sha256"] = digest(fs)
        ignore = ("case_byte_sha256","built_initramfs_sha256")
        trimmed = [{k:v for k,v in cases[name].items() if k not in ignore} for name in cases]
        changed = negative_delta(*trimmed)
        if reference is not None:
            need(cases == reference, "stock QEMU Linux versions disagree")
        reference = cases
        by_version[tag] = {"qemu_version": version, "qemu_sha256": PINS[tag],
                           "cases": cases, "wrong_middle_key_delta": changed}
    need(len(programs)==1, "authored guest build is not byte stable")
    return {
        "schema": "omega016-linux-r2d-thread-scheduler-v1", "base_commit": BASE,
        "release": RELEASE, "live_ce_run": False, "live_w32a": False, "gates_promoted": [],
        "linux_thread_lifecycle": True, "linux_user_mode_preemption": True,
        "linux_futex_sleep_wake": True, "actual_vm_boots": 4,
        "machine": "r2d", "configured_cpu": "sh7785", "configured_vcpus": 1,
        "kernel_sha256": PINS["kernel"], "authored_elf_sha256": programs.pop(),
        "compiled_window": audit_ref, "system_readiness": READY, "versions": by_version,
        "history_sha256_not_new_experiments": history,
        "source_sha256": {s:file_sha(HERE/s) for s in SOURCES},
        "scope": "real stock open Linux only; no OEM images, media, scheduler state, or CE compatibility claim",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("repo","toolchain-root","comparison-root","sh4cc-root","kernel"):
        parser.add_argument("--"+flag, required=True, type=lambda p:Path(p).resolve())
    parser.add_argument("--trace-dir",type=lambda p:Path(p).resolve(),
                        help="Existing private UART diagnostics directory")
    try:
        print(json.dumps(run(parser.parse_args()),sort_keys=True,indent=2))
    except (OSError, subprocess.SubprocessError, ValueError) as e:
        print(f"o16-r2d-threads: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
