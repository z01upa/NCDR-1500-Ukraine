#!/usr/bin/env python3
"""Authored SH-4 TCG control for only the optional PTEA readback hunk."""

import argparse
import json
from pathlib import Path
import resource
import select
import signal
import struct
import subprocess
import tempfile
from time import monotonic

PROBE = Path(__file__).with_suffix(".S")
EXPECTED = (0x50544541, 0x0B, 0x04, 0x00, 0x0C020000)
RECEIPT = struct.Struct("<5I")


class QMP:
    def __init__(self, proc):
        self.proc = proc
        self.pending = b""

    def receive(self):
        fd = self.proc.stdout.fileno()
        deadline = monotonic() + 5
        while b"\n" not in self.pending:
            timeout = max(0, deadline - monotonic())
            if not select.select([fd], [], [], timeout)[0]:
                raise TimeoutError("QMP timed out")
            chunk = self.proc.stdout.read(4096)
            if not chunk:
                raise EOFError("QEMU closed QMP")
            self.pending += chunk
        line, self.pending = self.pending.split(b"\n", 1)
        return json.loads(line)

    def command(self, cmd, **kwargs):
        request = {"execute": cmd, "arguments": kwargs}
        self.proc.stdin.write(json.dumps(request).encode() + b"\n")
        self.proc.stdin.flush()
        while True:
            msg = self.receive()
            if "return" in msg:
                return msg["return"]
            if "error" in msg:
                raise RuntimeError(f"{cmd}: {msg['error']}")


def run_cpu(args, cpu):
    with tempfile.TemporaryDirectory(prefix="pteatest-") as directory:
        root = Path(directory)
        elf, obj, payload, flash, record, stderr = [
            root / p for p in ("fixture.elf", "fixture.o", "fixture.bin",
                               "fixture.pflash", "scratch.bin", "stderr.txt")
        ]
        prefix = args.binutils_prefix
        for cmd in [
            [prefix + "as", "-little", "--isa=sh4", str(PROBE), "-o", str(obj)],
            [prefix + "ld", "-EL", "-Ttext=0xa0000000", "--entry=_start",
             str(obj), "-o", str(elf)],
            [prefix + "objcopy", "-O", "binary", "-j", ".text", str(elf), str(payload)],
        ]:
            subprocess.run(cmd, check=True)
        flash.write_bytes(payload.read_bytes().ljust(16 * 1024 * 1024, b"\xff"))
        cmd = [
            args.qemu, "-M", "r2d", "-cpu", cpu, "-nodefaults", "-nic", "none",
            "-display", "none", "-serial", "none", "-monitor", "none", "-S",
            "-qmp", "stdio", "-icount", "shift=0,align=off,sleep=off",
            "-drive", f"if=pflash,index=0,format=raw,readonly=on,file={flash}",
        ]
        if args.bios_directory:
            cmd += ["-L", args.bios_directory]

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        with stderr.open("wb") as log, subprocess.Popen(
            cmd, bufsize=0, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log
        ) as proc:
            q = QMP(proc)
            result = None
            negative_status = None
            try:
                if "QMP" not in q.receive():
                    raise RuntimeError("Missing QMP greeting")
                q.command("qmp_capabilities")
                q.command("cont")
                deadline = monotonic() + 5
                while monotonic() < deadline:
                    q.command("pmemsave", val=0x0C009000, size=RECEIPT.size,
                              filename=str(record))
                    read = RECEIPT.unpack(record.read_bytes())
                    if read[0] == EXPECTED[0]:
                        result = read
                        break
            except (EOFError, BrokenPipeError):
                negative_status = proc.wait(timeout=5)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=5)

        if args.expect == "missing":
            diag = stderr.read_text(errors="replace")
            if (result is not None or negative_status != -signal.SIGABRT or
                    "long read to SH7750_PTEA_A7" not in diag or
                    "not supported" not in diag):
                raise AssertionError(f"{cpu}: expected named unsupported PTEA read")
            print(f"{cpu}: expected named PTEA SIGABRT after a legal write")
        else:
            if result != EXPECTED:
                raise AssertionError(f"{cpu}: expected {EXPECTED!r}, got {result!r}")
            print(f"{cpu}: guest PTEA 0b,04,00; neighboring TTB unchanged")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--qemu", default="qemu-system-sh4")
    p.add_argument("--binutils-prefix", default="sh4-linux-gnu-")
    p.add_argument("--bios-directory")
    p.add_argument("--expect", choices=("readback", "missing"), default="readback")
    args = p.parse_args()
    for cpu in ("sh7750r", "sh7751r"):
        run_cpu(args, cpu)


if __name__ == "__main__":
    main()
