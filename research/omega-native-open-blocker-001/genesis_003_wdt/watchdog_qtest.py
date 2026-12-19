#!/usr/bin/env python3
"""Controller-level SH775x WDT checks using QEMU's discrete qtest clock.

No guest or Siemens inputs. A separate TCG guest is needed to validate CPU
interrupt/reset delivery; these checks only test the device/register model.
"""

import argparse
from contextlib import contextmanager
import subprocess

P4_CNT = 0xFFC00008
P4_CSR = 0xFFC0000C
A7_CNT = 0x1FC00008
A7_CSR = 0x1FC0000C
CLOCK_HZ = 60_000_000
NS = 1_000_000_000


class Controller:
    def __init__(self, proc):
        self.proc = proc
        self.time = 0
        self.checks = 0

    def call(self, cmd):
        self.proc.stdin.write(cmd + "\n")
        self.proc.stdin.flush()
        answer = self.proc.stdout.readline().split()
        if not answer or answer[0] != "OK":
            raise RuntimeError(f"{cmd}: unexpected qtest reply {answer}")
        return answer[1:]

    def check(self, got, expected, label):
        if got != expected:
            raise AssertionError(
                f"{label}, t={self.time} ns: got {got:#x}, expected {expected:#x}"
            )
        self.checks += 1

    def read(self, address, width="b"):
        (value,) = self.call(f"read{width} {address:#x}")
        return int(value, 16)

    def write(self, address, value, width="w"):
        self.call(f"write{width} {address:#x} {value:#x}")

    def step(self, delta):
        (clock,) = self.call(f"clock_step {delta}")
        self.check(int(clock), self.time + delta, "clock advance")
        self.time += delta

    def at(self, when):
        if when < self.time:
            raise ValueError("clock would move backwards")
        self.step(when - self.time)


@contextmanager
def controller(qemu, bios_directory, cpu):
    cmd = [
        qemu, "-M", "r2d,accel=qtest", "-cpu", cpu, "-display", "none",
        "-nodefaults", "-qtest", "stdio", "-qtest-log", "/dev/null",
    ]
    if bios_directory:
        cmd += ["-L", bios_directory]
    with subprocess.Popen(
        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    ) as proc:
        try:
            yield Controller(proc)
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)


def tick_time(tick, divider):
    # Virtual divider input and free-running phase are QEMU lab choices.
    return (tick * divider * NS + CLOCK_HZ - 1) // CLOCK_HZ


def run_case(q):
    for addr in (P4_CNT, P4_CSR, A7_CNT, A7_CSR):
        q.check(q.read(addr), 0, "external power-on state")
    q.write(P4_CNT, 0x5AB3)
    q.write(A7_CSR, 0xA507)
    q.check(q.read(A7_CNT), 0xB3, "counter A7 alias")
    q.check(q.read(P4_CSR), 0x07, "control P4 alias")
    q.write(P4_CNT, 0xA5C4)  # Wrong register's key.
    q.write(A7_CSR, 0x5AC7)
    q.write(P4_CNT, 0x27, "b")
    q.write(A7_CSR, 0x97, "b")
    q.write(A7_CNT, 0x12345A01, "l")
    q.write(P4_CSR, 0x1234A587, "l")
    q.check(q.read(P4_CNT), 0xB3, "counter unchanged after wrong key/width")
    q.check(q.read(A7_CSR), 0x07, "control unchanged after wrong key/width")
    # Incorrect width is rejected; do not infer the silicon bus result value.
    q.read(P4_CNT, "w")
    q.read(A7_CSR, "l")
    q.check(q.read(P4_CNT), 0xB3, "counter unchanged after wrong-width read")
    q.check(q.read(A7_CSR), 0x07, "control unchanged after wrong-width read")
    q.step(1_000_000)
    q.check(q.read(P4_CNT), 0xB3, "disabled counter stays fixed")

    for cks in range(8):
        divider = 32 << cks
        # RSTS is ignored for interval timing; alternate its value.
        disabled = cks | (0x20 if cks % 2 else 0)
        enabled = disabled | 0x80

        q.write(A7_CSR, 0xA500 | disabled)
        q.write(P4_CNT, 0x5AFC)
        q.step(257)  # Ensure enable is not tied to virtual epoch zero.
        q.check(q.read(P4_CNT), 0xFC, f"CKS {cks}: stopped preload")
        last_tick = q.time * CLOCK_HZ // (NS * divider)
        q.write(P4_CSR, 0xA500 | enabled)
        q.at(tick_time(last_tick + 1, divider) - 1)
        q.check(q.read(P4_CNT), 0xFC, f"CKS {cks}: before first tick")
        q.step(1)
        q.check(q.read(A7_CNT), 0xFD, f"CKS {cks}: first tick")

        deadline = tick_time(last_tick + 4, divider)
        q.at(deadline - 1)
        q.check(q.read(P4_CNT), 0xFF, f"CKS {cks}: before overflow")
        q.check(q.read(P4_CSR), enabled, f"CKS {cks}: clear pre-overflow status")
        q.step(1)
        q.check(q.read(A7_CNT), 0, f"CKS {cks}: wrap")
        q.check(q.read(A7_CSR), enabled | 8, f"CKS {cks}: IOVF set, WOVF clear")
        q.check(q.read(A7_CSR), enabled | 8, f"CKS {cks}: read does not clear")
        q.write(A7_CSR, 0xA500 | enabled)
        q.check(q.read(P4_CSR), enabled, f"CKS {cks}: keyed acknowledge")

        next_deadline = tick_time(last_tick + 260, divider)
        q.at(next_deadline - 1)
        q.check(q.read(A7_CNT), 0xFF, f"CKS {cks}: no drift before next wrap")
        q.check(q.read(P4_CSR), enabled, f"CKS {cks}: IOVF stays cleared")
        q.step(1)
        q.check(q.read(A7_CNT), 0, f"CKS {cks}: second wrap")
        q.check(q.read(A7_CSR), enabled | 8, f"CKS {cks}: second IOVF")

        # Freeze an arbitrary live value and check after a further 256 ticks.
        q.at(tick_time(last_tick + 267, divider))
        q.check(q.read(P4_CNT), 7, f"CKS {cks}: count after wrap")
        q.write(A7_CSR, 0xA500 | disabled)
        q.at(tick_time(last_tick + 523, divider))
        q.check(q.read(A7_CNT), 7, f"CKS {cks}: frozen")
        q.check(q.read(A7_CSR), disabled, f"CKS {cks}: no disabled overflow")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-sh4")
    parser.add_argument("--bios-directory")
    args = parser.parse_args()
    for cpu in ("sh7750r", "sh7751r"):
        with controller(args.qemu, args.bios_directory, cpu) as q:
            run_case(q)
            print(
                f"{cpu}: {q.checks} checks PASS (qtest, 8 divisors, two wraps each)"
            )


if __name__ == "__main__":
    main()
