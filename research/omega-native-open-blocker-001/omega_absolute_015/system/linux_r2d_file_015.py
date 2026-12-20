#!/usr/bin/env python3
"""Run real read-only Linux VFS operations on an authored R2D initramfs."""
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

BASE = "7ca5eeff19c899cbe3550819282d80dbee7473d6"
REPO_AREA = "research/omega-native-open-blocker-001"
RELEASE = "BLOCKER 001 / NO_GO"
KERNEL_SHA = "29d9b2aba604a0f53a5dc3b5d0f2b8e35d497de1129f8ee5139eb6fdf0db692f"
PINS = {
    "qemu-10.0.13": "ed81093a5dd25410ee2afbeb39dd6ace2699752316879383835c2b5eb2afeecd",
    "qemu-11.1.4": "2b803ed06db66d7525a935561c2e894a1d99e4c014b563b71e0cf5bedd41487a",
    "usr/bin/sh4-linux-gnu-gcc-14": "3e84fa1bd4dc35ffab8f584ea5d5146757fee4261e14bbfff7136fb7875edcf7",
    "usr/libexec/gcc-cross/sh4-linux-gnu/14/cc1": "b842940b5207f2dcdbb18b821dfcf0279e5673fda99fc48ab6face6d7045aa25",
}
HISTORY = {
    "006/ROM-REFERENCE.json": "host reference bytes, not native reading",
    "008/system-storage/STORAGE-008.uk.md": "bounded metadata and registration obstacles",
    "009/system-storage/STORAGE-009.uk.md": "ROMHDR and local name lookup, not a handle",
    "010/system-core/QEMU-CORE-010.json": "last detached NK process/thread and TID, no FILESYS",
    "011/sh4/SH4-CONFORMANCE-011.json": "separate MAC.L discrepancy",
    "012/sh4/MACW-BACKPORTS-012.json": "separate MAC.W/reset observations",
    "013/sh4/FPU-COMPARISON-013.json": "authored FPU, no OEM system startup",
    "014/sh4/SH4-CONTEXT-COMPARISON-014.json": "authored cooperative context, no kernel scheduling",
    "014/storage/OPTICAL-MEDIA-GENERATION-014.json": "authored optical transport, no system VFS",
}
N = 6663
HERE = Path(__file__).resolve().parent
GUEST_SRC = ("linux_guest_015.c", "linux_guest_015_start.S")
# Independent ordered evidence blueprint: no guest contains these bytes.
BLUEPRINT = (
    ("S", "linux_init", 1),
    ("W", "first64", 0, 64),
    ("W", "dup_shared", 64, 17),
    ("W", "independent64", 0, 64),
    ("S", "child_private_byte", 109),
    ("W", "child_boundary", 4090, 24),
    ("S", "parent_observed_fork_position", 4114),
    ("S", "parent_private_byte", 35),
    ("W", "closed_before_reopen", 0, -9),
    ("W", "full", 0, N),
    ("W", "full_eof", N, 0),
    ("S", "missing_file", -2),
    ("W", "reopen64", 0, 64),
    ("W", "short_tail", N-11, 11),
    ("W", "tail_eof", N, 0),
    ("W", "closed_after_reopen", 0, -9),
    ("S", "all_observations_complete", 1),
)


def need(cond, why):
    if not cond:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file_sha(file):
    with file.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def asset_bytes(change=False):
    raw = bytearray(((i*71) ^ ((i>>3)*29) ^ ((i>>8)*149)) & 255 for i in range(N))
    if change:
        raw[4096] ^= 0x40
    return bytes(raw)


def cpio_newc(init_elf, fixture):
    """Canonical Linux newc initramfs, entirely authored and disposable."""
    result = bytearray()
    rows = (
        (".", 0o40755, b"", 0, 0, 2),
        ("dev", 0o40755, b"", 0, 0, 2),
        ("dev/console", 0o20600, b"", 5, 1, 1),
        ("init", 0o100755, init_elf, 0, 0, 1),
        ("fixture.bin", 0o100444, fixture, 0, 0, 1),
        ("TRAILER!!!", 0, b"", 0, 0, 1),
    )
    for i, (name, mode, payload, rmajor, rminor, links) in enumerate(rows, 1):
        raw_name = name.encode("ascii") + b"\0"
        fields = (i, mode, 0, 0, links, 0, len(payload), 0, 0,
                  rmajor, rminor, len(raw_name), 0)
        result.extend(b"070701" + "".join(f"{v:08x}" for v in fields).encode("ascii"))
        result.extend(raw_name)
        result.extend(bytes((-len(result)) % 4))
        result.extend(payload)
        result.extend(bytes((-len(result)) % 4))
    return bytes(result)


def signed32(s):
    v = int(s, 16)
    return v if v < (1 << 31) else v - (1 << 32)


def expected_observations(fixture):
    return [x if x[0] == "S" else (*x, fixture[x[2]:x[2]+max(0, x[3])])
            for x in BLUEPRINT]


def parse_transcript(data, fixture):
    meta = re.findall(rb"(?m)^O15:K Linux ([a-zA-Z0-9.+_-]+) (sh[0-9a-z_-]+)\r?$", data)
    need(len(meta)==1 and b"Kernel panic" not in data, "no valid Linux uname marker")
    rows = []
    for line in data.replace(b"\r", b"").splitlines():
        if not line.startswith(b"O15:") or line.startswith(b"O15:K "):
            continue
        m = re.fullmatch(rb"O15:S ([a-z0-9_]+) ([a-f0-9]{8})", line)
        if m:
            rows.append(("S", m[1].decode(), signed32(m[2])))
            continue
        m = re.fullmatch(rb"O15:W ([a-z0-9_]+) ([a-f0-9]{8}) ([a-f0-9]{8}) ([a-f0-9]*)", line)
        need(m is not None, "bad/incomplete guest witness")
        got = signed32(m[3])
        need(len(m[4]) == 2*max(0, got), "read count/serial data length differ")
        rows.append(("W", m[1].decode(), signed32(m[2]), got, bytes.fromhex(m[4].decode())))
    need(rows == expected_observations(fixture), "guest read bytes, offsets, or lifecycle disagree with oracle")
    return rows


def summarize(rows):
    return [
        {"event": x[1], "value": x[2]} if x[0] == "S" else
        {"window": x[1], "starting_offset": x[2], "signed_read_result": x[3],
         "payload_sha256": sha(x[4])}
        for x in rows
    ]


def negative_changes(pos, neg):
    need(len(pos) == len(neg), "different guest event sequence")
    result = {}
    for a, b in zip(pos, neg, strict=True):
        if a[0] == "S":
            need(a == b, "guest status changed after file-byte intervention")
            continue
        need(a[:4] == b[:4] and len(a[4]) == len(b[4]), "guest metadata changed after intervention")
        changes = [i for i,(x,y) in enumerate(zip(a[4], b[4], strict=True)) if x != y]
        if changes:
            result[a[1]] = changes
    need(result == {"child_boundary": [6], "full": [4096]}, "change landed outside expected windows")
    return dict(sorted(result.items()))


def command(argv, *, env, cwd=None):
    p = subprocess.run(argv, cwd=cwd, env=env, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=45)
    if p.returncode:
        raise ValueError(f"{Path(str(argv[0])).name} exited {p.returncode}: "
                         + p.stdout.decode(errors="replace")[-1800:])
    return p.stdout


def tool_check(path, digest):
    need(file_sha(path) == digest, "unexpected pinned public input: " + path.name)
    return path


def elf_build(root, cc, tmp, env):
    gcc = tool_check(cc / "usr/bin/sh4-linux-gnu-gcc-14", PINS["usr/bin/sh4-linux-gnu-gcc-14"])
    k = "usr/libexec/gcc-cross/sh4-linux-gnu/14/cc1"
    tool_check(cc/k, PINS[k])
    assembler, linker = (root / f"usr/bin/sh4-linux-gnu-{name}" for name in ("as","ld"))
    command([gcc, "-S", "-m4-nofpu", "-ml", "-O2", "-ffreestanding", "-fno-builtin",
             "-fno-pic", "-fno-pie", "-fno-stack-protector", "-fno-unwind-tables",
             "-fno-asynchronous-unwind-tables", "-fno-ident", "-Wall", "-Wextra",
             "-Werror", HERE/GUEST_SRC[0], "-o", "body.s"], env=env, cwd=tmp)
    command([assembler, "-little", "--isa=sh4", "body.s", "-o", "body.o"], env=env, cwd=tmp)
    command([assembler, "-little", "--isa=sh4", HERE/GUEST_SRC[1], "-o", "start.o"], env=env, cwd=tmp)
    command([linker, "-EL", "-e", "_start", "--build-id=none", "start.o","body.o","-o","init"],
            env=env, cwd=tmp)
    body=(tmp/"init").read_bytes()
    need(body[:6]==b"\x7fELF\x01\x01" and body[16:20]==b"\x02\x00\x2a\x00" and len(body)<65536,
         "unexpected Linux SH4 program format")
    return body


def run_vm(qemu, qdata, env, kernel, fs, tmp):
    path = tmp/"fixture.cpio"
    path.write_bytes(fs)
    argv=[qemu, "-L", qdata, "-machine", "r2d", "-cpu", "sh7785",
          "-nodefaults", "-display", "none", "-nic", "none",
          "-serial", "null", "-serial", "stdio", "-monitor", "none",
          "-no-reboot", "-kernel", kernel, "-initrd", path,
          "-append", "printk.time=0 console=ttySC1 rdinit=/init loglevel=5 panic=1"]
    trace=bytearray()
    stop=time.monotonic()+35
    with subprocess.Popen(argv, cwd=tmp, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout, selectors.EVENT_READ)
                while time.monotonic()<stop and len(trace)<65536:
                    if not sel.select(max(0, stop-time.monotonic())):
                        break
                    out=os.read(proc.stdout.fileno(),8192)
                    if not out: break
                    trace.extend(out)
                    if re.search(rb"O15:FAIL [^\r\n]+[\r\n]", trace):
                        break
                    if re.search(rb"O15:S all_observations_complete 00000001[\r\n]", trace):
                        return bytes(trace)
            raise ValueError("missing full Linux result: " + trace.decode(errors="replace")[-4300:])
        finally:
            if proc.poll() is None:
                proc.terminate()
                try: proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill(); proc.wait()


def run(args):
    need(command(["git","-C",args.repo,"rev-parse","HEAD"],env=os.environ.copy()).strip().decode()==BASE,
         "wrong immutable OMEGA 014 source base")
    history = {}
    for path,scope in HISTORY.items():
        rev, name = path.split("/",1)
        fp = args.repo/REPO_AREA/("omega_absolute_"+rev)/name
        history[path]={"sha256":file_sha(fp),"scope":scope}
    kernel = tool_check(args.kernel, KERNEL_SHA)
    root, comp, cc = args.toolchain_root, args.comparison_root, args.sh4cc_root
    stdlib = "usr/lib/x86_64-linux-gnu"
    env = dict(os.environ, LD_LIBRARY_PATH=str(root/stdlib), LC_ALL="C", TZ="UTC")
    runners = {
        "qemu-10.0.13":(root, env),
        "qemu-11.1.4":(comp, dict(env, LD_LIBRARY_PATH=f"{comp/stdlib}:{root/stdlib}")),
    }
    by_version={}
    baseline=None
    programs=set()
    for name,(tree,qenv) in runners.items():
        qemu=tool_check(tree/"usr/bin/qemu-system-sh4",PINS[name])
        version = command([qemu,"--version"],env=qenv).decode("ascii").splitlines()[0]
        need(name.split("-")[1] in version, f"expected version {name}")
        records=[]
        meta={}
        for case, changed in (("positive",False),("changed_byte4096",True)):
            original = asset_bytes(changed)
            with tempfile.TemporaryDirectory(prefix="o15-linux-r2d-") as location:
                tmp=Path(location)
                elf=elf_build(root,cc,tmp,env)
                fs=cpio_newc(elf,original)
                trace=run_vm(qemu,tree/"usr/share/qemu",qenv,kernel,fs,tmp)
                if args.trace_dir is not None:
                    (args.trace_dir/(name+"-"+case+".log")).write_bytes(trace)
                rows=parse_transcript(trace,original)
                release=re.search(rb"(?m)^O15:K Linux ([a-zA-Z0-9.+_-]+) (sh[0-9a-z_-]+)\r?$",trace)
                need(release is not None, "kernel release witness absent")
                programs.add(sha(elf))
                records.append(rows)
                meta[case]={"kernel_release":release[1].decode("ascii"),
                            "kernel_machine":release[2].decode("ascii"),
                            "fixture_sha256":sha(original),"authored_init_elf_sha256":sha(elf),
                            "authored_initramfs_sha256":sha(fs),
                            "observations":summarize(rows)}
        changed=negative_changes(*records)
        if baseline is not None:
            need(baseline==records,"QEMU versions disagree on actual Linux VFS results")
        baseline=records
        by_version[name]={"version_string":version,"qemu_sha256":PINS[name],
                          "runs":meta,"changed_payload_offsets":changed}
    need(len(programs)==1,"author ELF build not reproducible")
    return {"schema":"omega015-linux-r2d-regular-file-lifecycle-v1","base_commit":BASE,
            "release":RELEASE,"kernel_sha256":KERNEL_SHA,"fresh_emulator_runs":4,
            "all_linux_reads_exact":True,"positive_author_file_bytes":N,
            "actual_linux_guest":True,"linux_ordinary_vfs":True,
            "cross_process_shared_file_position":True,"fork_private_byte_isolated":True,
            "live_ce_run":False,
            "live_w32a":False,"native_rom_bytes":0,"gates_promoted":[],
            "source_sha256":{x:file_sha(HERE/x) for x in (*GUEST_SRC,Path(__file__).name)},
            "historical_evidence_not_replayed":history,"versions":by_version,
            "unconfirmed":["root cause of historical Windows CE stop","OEM startup",
                           "FILESYS","W32A","genuine OEM descriptor and ROM file bytes",
                           "CDFS","Data Manager","Atlas","live route","physical"]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("repo","toolchain-root","comparison-root","sh4cc-root","kernel"):
        p.add_argument("--"+key, required=True, type=lambda x:Path(x).resolve())
    p.add_argument("--trace-dir", type=lambda x:Path(x).resolve(),
                   help="Optional existing private directory for actual Linux guest logs")
    a=p.parse_args()
    try:
        print(json.dumps(run(a),sort_keys=True,indent=2))
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        print(f"o15-linux-r2d: {e}",file=sys.stderr)
        return 2
    return 0


if __name__=="__main__":
    raise SystemExit(main())
