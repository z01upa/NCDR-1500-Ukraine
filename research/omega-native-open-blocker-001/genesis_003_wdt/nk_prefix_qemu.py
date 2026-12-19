#!/usr/bin/env python3
"""Compare bounded stock NK prefixes in private local QEMU R2D runs.

Only the pinned, covered transport bytes are loaded into the emulated Area 3.
A debugger sets PC once to an explicit candidate; never an OEM reset/handoff.
Fail closed before accessing external hardware, unknown RAM, or new opcodes.
No host devices, ISO, patched NK, planted output, or synthetic board response.
"""
from argparse import ArgumentParser
from bisect import bisect_right
from dataclasses import dataclass
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import re
import os
import select
import resource
import signal
import struct
import subprocess
import tempfile

PINS = {
    "transport": "d5a626f03cd1ef945d699b17332d57acf8f7c6fd7bbe765fbbcc771e14d90847",
    "image": "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906",
    "coverage": "e73f879b00b8ec4e042163075df0bc0c4304c32b28815e67b2f99ba775d28738",
}
MASK32 = 0xFFFFFFFF
PHYS = 0x1FFFFFFF
RESET_PC = 0xA0000000
AREA3_START, AREA3_END = 0x0C000000, 0x10000000
CANDIDATES = (0x8C1F0004, 0x8C1F0000)
ROMHDR_RETURN_PAUSED = (0xAC1F7640, 0x8C1F7640)
ROMHDR_SPAN = (0x8D4F1C00, 0x8D4FDBE4)
ROMHDR_G2_SHA = "8b771b431dcb6a25769bb2fdec43c2805a2448d97ea91c92c4f9c623bc318b1f"
PC = 16
WATCHDOG = {0xFFC00008: "WTCNT", 0xFFC0000C: "WTCSR"}
# Documented on-chip addresses only. Their values and runtime side effects
# belong to QEMU, not to this probe, even if the process fails to handle them.
P4 = {
    **WATCHDOG,
    0xFF000000: "PTEH",
    0xFF000004: "PTEL",
    0xFF000008: "TTB",
    0xFF00000C: "TEA",
    0xFF000010: "MMUCR",
    0xFF00001C: "CCR",
    0xFF000028: "INTEVT",
    0xFF000034: "PTEA",
    0xFF000038: "QACR0",
    0xFF00003C: "QACR1",
    0xFF800000: "BCR1",
    0xFF800004: "BCR2",
    0xFF800008: "WCR1",
    0xFF80000C: "WCR2",
    0xFF800010: "WCR3",
    0xFF800014: "MCR",
    0xFF800018: "PCR",
    0xFFD80000: "TOCR",
    0xFFD80004: "TSTR",
}
DELAYED = {"bra", "bsr", "braf", "bsrf", "jmp", "jsr", "rts", "rte", "bf/s", "bt/s"}
PLAIN = {"nop", "mova", "mov", "movt", "or", "xor", "and", "not", "neg",
         "add", "addc", "sub", "subc", "ldc", "stc", "lds", "sts",
         "shll", "shll2", "shll8", "shll16", "shlr", "shlr2", "shlr8", "shlr16",
         "sha", "shal", "shar", "shad", "shld", "cmp/eq", "cmp/ge", "cmp/gt",
         "cmp/hi", "cmp/hs", "cmp/pl", "cmp/pz", "cmp/str", "tst", "dt",
         "exts.b", "exts.w", "extu.b", "extu.w", "swap.b", "swap.w",
         "mul.l", "muls.w", "mulu.w", "dmuls.l", "dmulu.l", "sett", "clrt",
         "bf", "bt", *DELAYED}
MEMORY = {"mov.b": 1, "mov.w": 2, "mov.l": 4,
          "ldc.l": 4, "lds.l": 4, "stc.l": 4, "sts.l": 4}


def req(ok, reason):
    if not ok:
        raise ValueError(reason)


def hx(v):
    return f"0x{v:08X}"


def sha(data):
    return sha256(data).hexdigest()


class Guard(Exception):
    """A probe-side stop, not a guest exception or a QEMU failure."""

    def __init__(self, why, address=None):
        super().__init__(why)
        self.why, self.address = why, address
        self.memory_access = None


class Input:
    def __init__(self, args):
        b = args.transport.read_bytes()
        self.img = args.image.read_bytes()
        meta = args.coverage.read_bytes()
        for name, data in (("transport", b), ("image", self.img), ("coverage", meta)):
            req(sha(data) == PINS[name], f"unexpected pinned {name}")
        j = json.loads(meta)
        self.base, self.end = j["base"], j["end"]
        req(self.base + len(self.img) == self.end, "addressed image geometry")
        req(not j["overlapping_packets"] and j["sha256"] == PINS["image"],
            "sparse image layout changed")
        self.ranges = [(x["start"] & PHYS, ((x["end"] - 1) & PHYS) + 1)
                       for x in j["regions"] if x["present"]]
        self.starts = [x[0] for x in self.ranges]
        req(self.base == CANDIDATES[1] and self.base & PHYS == self.ranges[0][0] and
            all(AREA3_START <= a < z <= AREA3_END for a, z in self.ranges) and
            all(prev[1] < nxt[0] for prev, nxt in zip(self.ranges, self.ranges[1:])),
            "expected ordered, disjoint stock deliveries in Area 3")
        req(sum(z - a for a, z in self.ranges) == j["mapped_bytes"], "sparse coverage")
        off = self.img_offset
        self.map = [(a, z, sha(self.img[off(a):off(z)])) for a, z in self.ranges]
        self.map_hash = sha(json.dumps(self.map, separators=(",", ":")).encode())

    def covered(self, phys, size):
        n = bisect_right(self.starts, phys) - 1
        return n >= 0 and phys + size <= self.ranges[n][1]

    def img_offset(self, phys):
        return phys - (self.base & PHYS)

    def instruction(self, pc):
        phys = pc & PHYS
        if not (0x80000000 <= pc < 0xC0000000 and self.covered(phys, 2)):
            raise Guard("instruction_outside_covered_NK", pc)
        offset = self.img_offset(phys)
        return self.img[offset:offset + 2]

    def prepare(self, td):
        out = []
        for i, (a, z, check) in enumerate(self.map):
            b = self.img[self.img_offset(a):self.img_offset(z)]
            req(sha(b) == check, "delivery identity")
            file = td / f"r{i:03d}"
            file.write_bytes(b)
            out.extend(("-device", f"loader,file={file},addr={hex(a)},force-raw=on"))
        return out


class Rsp:
    """Minimal local RSP over private subprocess stdio; no sockets or memory writes."""

    def __init__(self, child):
        self.child = child
        self.buf = b""
        self.request("qSupported")
        req(self.request("?").startswith(("T", "S")), "not a stopped QEMU CPU")

    def close(self):
        self.child.stdin.close()
        self.child.stdout.close()

    def send(self, b):
        self.child.stdin.write(b)
        self.child.stdin.flush()

    def ch(self):
        if not self.buf:
            fd = self.child.stdout.fileno()
            if not select.select([fd], [], [], 6)[0]:
                raise TimeoutError("private GDB pipe timed out")
            self.buf = os.read(fd, 4096)
            if not self.buf:
                raise EOFError("QEMU GDB pipe closed")
        result, self.buf = self.buf[:1], self.buf[1:]
        return result

    def request(self, command):
        b = command.encode("ascii")
        self.send(b"$" + b + b"#" + f"{sum(b) & 255:02x}".encode())
        req(self.ch() == b"+", f"GDB failed to acknowledge {command}")
        req(self.ch() == b"$", "GDB reply malformed")
        payload = bytearray()
        while (c := self.ch()) != b"#":
            payload += c
        expected = self.ch() + self.ch()
        req(expected == f"{sum(payload) & 255:02x}".encode(), "bad GDB checksum")
        self.send(b"+")
        return payload.decode("ascii")

    def regs(self):
        g = bytes.fromhex(self.request("g"))
        req(len(g) >= 23 * 4 and len(g) % 4 == 0, "wrong SH-4 debugger register file")
        return struct.unpack("<" + "I" * (len(g) // 4), g)

    def set_candidate_pc(self, candidate):
        req(candidate in CANDIDATES, "not a pinned entry candidate")
        req(self.request(f"P{PC:x}={candidate.to_bytes(4, 'little').hex()}") == "OK",
            "debugger PC transfer failed")

    def read(self, a, n):
        r = self.request(f"m{a:x},{n:x}")
        if re.fullmatch(r"E[0-9a-fA-F]{2}", r):
            raise Guard("debugger_cannot_read_covered_instruction", a)
        result = bytes.fromhex(r)
        req(len(result) == n, "GDB read width mismatch")
        return result

    def step(self):
        return self.request("s")


@dataclass(frozen=True)
class Access:
    pc: int
    kind: str
    addr: int
    width: int
    value: int | None = None
    destination_gpr: int | None = None

    def describe(self):
        return dict(pc=hx(self.pc), direction=self.kind, p4_address=hx(self.addr),
                    register=P4[self.addr], width=self.width,
                    value_before_execution=hx(self.value) if self.value is not None else None)


def fields(operands):
    parts = re.split(r",(?=[^()]*(?:\(|$))", operands)
    return [s.strip() for s in parts]


def register_value(regs, s, pc):
    if re.fullmatch(r"r(?:\d|1[0-5])", s):
        return regs[int(s[1:])]
    if s == "gbr":
        return regs[18]
    if re.fullmatch(r"-?(?:0x[0-9a-f]+|[0-9]+)", s):
        return int(s, 0)
    raise Guard("unsupported_register_or_immediate", pc)


def effective(regs, operand, width, pc):
    sv = lambda x: register_value(regs, x.strip(), pc)
    if operand.startswith("@(") and operand.endswith(")"):
        a = operand[2:-1].split(",")
        if len(a) != 2:
            raise Guard("unsupported_indexed_address", pc)
        return (sv(a[0]) + sv(a[1])) & MASK32
    if operand.startswith("@-"):
        return (sv(operand[2:]) - width) & MASK32
    if operand.startswith("@"):
        return sv(operand[1:].removesuffix("+")) & MASK32
    if operand.startswith("0x"):
        return sv(operand) & MASK32
    raise Guard("unsupported_operand", pc)


def accesses(ctx, stock, gdb, regs, pc, visited):
    b = stock.instruction(pc)
    if pc not in visited:
        req(gdb.read(pc, 2) == b, "loaded instruction disagrees with pinned NK")
        visited.add(pc)
    i, = ctx.disassemble(b, pc).instructions
    req(i.length == 2 and i.addr.offset == pc, "disassembler lost SH-4 alignment")
    op, args = i.mnem.lower(), fields(i.body.lower())
    if op in MEMORY:
        width = MEMORY[op]
        if len(args) != 2:
            raise Guard("unexpected_instruction_operands", pc)
        a, z = args
        if a.startswith(("@", "0x")) and not z.startswith("@"):
            dest = int(z[1:]) if re.fullmatch(r"r(?:[0-9]|1[0-5])", z) else None
            return op, [Access(pc, "read", effective(regs, a, width, pc), width,
                               destination_gpr=dest)]
        if z.startswith("@") and not a.startswith("@"):
            # STC/STS.L sources are control registers; the address is still
            # resolved exactly. Record a write value only for a known GPR.
            val = regs[int(a[1:])] if re.fullmatch(r"r(?:[0-9]|1[0-5])", a) else None
            return op, [Access(pc, "write", effective(regs, z, width, pc), width,
                              None if val is None else val & ((1 << (8 * width)) - 1))]
        raise Guard("unexpected_memory_form", pc)
    if op in PLAIN and "@" not in i.body:
        return op, []
    if op in {"jmp", "jsr"} and len(args) == 1 and re.fullmatch(r"@r(?:[0-9]|1[0-5])", args[0]):
        return op, []
    raise Guard(f"unverified_instruction_{op}", pc)


def memory_guard(acc, image, written):
    a, w = acc.addr, acc.width
    if a in P4:
        return
    if 0x80000000 <= a < 0xC0000000:
        phys = a & PHYS
        if not AREA3_START <= phys < phys+w <= AREA3_END:
            raise Guard(f"pre_external_access_{acc.kind}", a)
        if acc.kind == "read":
            if not image.covered(phys, w) and any(j not in written for j in range(phys, phys+w)):
                raise Guard("pre_read_from_undelivered_and_unwritten_RAM", a)
        elif any(image.covered(i, 1) for i in range(phys, phys+w)):
            raise Guard("pre_write_to_covered_NK", a)
        return
    # No guards that label arbitrary P0/P3 addresses, reset flash, or unrelated
    # P4/MMIO as valid RAM or unknown registers with fixed values.
    raise Guard(f"pre_unclassified_access_{acc.kind}", a)


def nocore():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def probe(qemu, qemu_data, ctx, image, td, deliveries, candidate, budget, watch_trace,
          record_modeled_mmio=False):
    err = td / "stderr"
    qlog = td / "translate.log"
    opts = [qemu, "-M", "r2d", "-display", "none", "-serial", "none", "-nic", "none",
            "-monitor", "none", "-nodefaults", "-S",
            "-chardev", "stdio,mux=off,id=rsp",
            "-gdb", "chardev:rsp", "-d", "in_asm,guest_errors", "-D", str(qlog), *deliveries]
    if qemu_data:
        opts += ["-L", str(qemu_data)]
    if watch_trace:
        opts += ["-trace", "enable=sh7750_wdt_write"]
    with err.open("wb") as f:
        proc = subprocess.Popen(opts, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=f, preexec_fn=nocore)
    visited, written, stepped, first_p4 = set(), set(), [], []
    first_stack = None
    mmio_results = []
    guard_intent = None
    ptea_prefix = None
    ptea_spill = None
    pending = []
    romhdr_ram = None
    common_prefix = None
    sstep_mask = None
    gdb = None
    delay_at = None
    kind = None
    address = None
    before = reg = None
    try:
        gdb = Rsp(proc)
        sstep_mask = gdb.request("qqemu.sstep")
        req(sstep_mask.lower() == "0x7", "expected QEMU default stepping mask (ENABLE/NOIRQ/NOTIMER)")
        before = gdb.regs()
        req(before[PC] == RESET_PC, "unexpected QEMU R2D paused reset PC")
        gdb.set_candidate_pc(candidate)
        reg = gdb.regs()
        req(reg[PC] == candidate and reg[:PC] == before[:PC] and reg[PC+1:] == before[PC+1:],
            "not a PC-only transfer")
        for _ in range(budget):
            p = reg[PC]
            if p == 0xAC1F3D5E:
                req(common_prefix is None, "unexpected repeated first watchdog access")
                common_prefix = sha(json.dumps(stepped, separators=(",", ":")).encode())
            if record_modeled_mmio and p == 0x8C1F3EE0 and ptea_prefix is None:
                ptea_prefix = sha(json.dumps(stepped, separators=(",", ":")).encode())
            if p in ROMHDR_RETURN_PAUSED and romhdr_ram is None:
                a, z = ROMHDR_SPAN
                req(all((x & PHYS) in written for x in range(a, z)),
                    "ROMHDR span not entirely written by uninterrupted observed guest")
                b = b"".join(gdb.read(x, min(0x700, z - x)) for x in range(a, z, 0x700))
                req(len(b) == z - a, "ROMHDR native readback wrong length")
                romhdr_ram = dict(virtual_begin=hx(a), virtual_end_exclusive=hx(z),
                                  byte_count=len(b), sha256=sha(b),
                                  agrees_with_GENESIS002_isolated_ROMHDR_reference=sha(b) == ROMHDR_G2_SHA,
                                  physical_writes_recorded_by_this_guest=True)
            # If QEMU stops on the slot itself, it is checked normally. If
            # QEMU steps the control+slot atomically, anticipate the slot.
            op, pending = accesses(ctx, image, gdb, reg, p, visited)
            possible_slot = []
            delay_at = p + 2 if op in DELAYED else None
            if delay_at is not None:
                _, possible_slot = accesses(ctx, image, gdb, reg, delay_at, visited)
            for a in pending + possible_slot:
                try:
                    memory_guard(a, image, written)
                except Guard as guard:
                    guard.memory_access = a
                    raise
            stopped = gdb.step()
            req(stopped.startswith(("T05", "S05")), f"unexpected GDB stop {stopped}")
            next_reg = gdb.regs()
            done = pending + (possible_slot if delay_at is not None and next_reg[PC] != delay_at else [])
            for a in done:
                if a.addr in P4:
                    first_p4.append({**a.describe(), "did_return_to_debugger": True})
                    if record_modeled_mmio and a.kind == "read" and a.destination_gpr is not None:
                        dst = a.destination_gpr
                        mmio_results.append(dict(pc=hx(a.pc), register=P4[a.addr], p4_address=hx(a.addr),
                                                 destination=f"r{dst}", register_readback=hx(next_reg[dst])))
                elif a.kind == "write":
                    addr = a.addr & PHYS
                    written.update(range(addr, addr+a.width))
                    if record_modeled_mmio and a.pc == 0x8C1F3EE2:
                        actual = int.from_bytes(gdb.read(a.addr, a.width), "little")
                        req(actual == a.value, "guest PTEA context-store readback differs")
                        ptea_spill = dict(pc=hx(a.pc), virtual=hx(a.addr), physical=hx(addr),
                                          width=a.width, value=hx(actual))
                    if first_stack is None:
                        actual = int.from_bytes(gdb.read(a.addr, a.width), "little")
                        req(a.value is None or actual == a.value, "first stock RAM store readback disagrees")
                        first_stack = dict(pc=hx(a.pc), virtual=hx(a.addr), physical=hx(addr),
                                           width=a.width, value=hx(actual),
                                           observed_by_debugger=True)
            stepped.append((hx(p), hx(next_reg[PC])))
            reg = next_reg
            pending = []
            delay_at = None
        kind = "guard_instruction_budget"
    except Guard as e:
        kind, address = e.why, e.address
        if e.memory_access is not None:
            a = e.memory_access
            guard_intent = dict(instruction_pc=hx(a.pc), virtual_address=hx(a.addr), width=a.width,
                                direction=a.kind, blocked_before_QEMU_step=True)
    except EOFError:
        rc = proc.wait(timeout=6)
        req(before is not None and reg is not None, f"QEMU stopped before guest entry: {err.read_text()}")
        msg = err.read_text()
        req(rc == -signal.SIGABRT and "not supported" in msg,
            f"unclassified QEMU termination {rc}: {msg[:300]}")
        kind = "QEMU_process_SIGABRT"
        if len(pending) == 1 and pending[0].addr in P4:
            a = pending[0]
            first_p4.append({**a.describe(), "did_return_to_debugger": False})
            address = a.addr
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        if gdb:
            gdb.close()

    # Emit only compact observations, never OEM instructions, buffers or arbitrary memory.
    log = err.read_text()
    diagnostics = re.findall(r"(?im)^.*(?:not supported| ignored).*$", log)
    translated = qlog.read_text() if qlog.exists() else ""
    all_tbs = len(re.findall(r"(?m)^IN: ", translated))
    traces = [dict(register="WTCSR" if control == "1" else "WTCNT",
                   value=hx(int(raw, 16)), keyed=keyed == "1")
              for control, raw, keyed in re.findall(
                  r"sh7750_wdt_write control=(0|1) value=(0x[0-9a-f]+) keyed=(0|1)",
                  translated + "\n" + log, flags=re.I)]
    wdt = [x for x in first_p4 if int(x["p4_address"], 16) in WATCHDOG]
    return dict(
        emulator_version=subprocess.check_output([qemu, "--version"], text=True).splitlines()[0],
        emulator_binary_sha256=sha(Path(qemu).read_bytes()),
        reset_PC_before_debugger_transfer=hx(before[PC]),
        entry_PC_only_transfer=hx(candidate),
        guest_registers_except_PC_preserved_by_debugger=True,
        debugger_sstep_mask_observed=sstep_mask,
        debugger_sstep_defaults_leave_IRQ_timers_out=True,
        successful_debugger_steps=len(stepped),
        unique_verified_instruction_bytes_sites=len(visited),
        pc_transition_trace_sha256=sha(json.dumps(stepped, separators=(",", ":")).encode()),
        transitions_before_first_WTCSR_sha256=common_prefix,
        last_completed_transition=stepped[-1] if stepped else None,
        stop_category=kind,
        stop_PC_last_paused=hx(reg[PC]),
        stop_address=hx(address) if address is not None else None,
        traced_translation_block_headers=all_tbs,
        diagnostics=diagnostics,
        standard_register_access_intents_and_returns=first_p4,
        watchdog_write_return_count=sum(x["did_return_to_debugger"] for x in wdt),
        independent_QEMU_WDT_model_write_trace_enabled=watch_trace,
        independent_QEMU_WDT_model_write_trace=traces,
        first_native_RAM_write=first_stack,
        initial_ROMHDR_RAM_readback=romhdr_ram,
        no_OEM_reset_or_handoff_observed=True,
        no_Siemens_MMIO_replies_supplied=True,
        live_W32A_or_CE_session=False,
        **(dict(completed_modeled_MMIO_readbacks=mmio_results, guard_blocked_memory_intent=guard_intent,
                PTEA_old_value_guest_RAM_spill=ptea_spill, transitions_before_PTEA_read_sha256=ptea_prefix)
           if record_modeled_mmio else {}),
    )


def main():
    p = ArgumentParser(description=__doc__)
    p.add_argument("transport", type=Path)
    p.add_argument("image", type=Path)
    p.add_argument("coverage", type=Path)
    p.add_argument("--stock-qemu", type=Path)
    p.add_argument("--candidate-qemu", type=Path)
    p.add_argument("--qemu-data", type=Path)
    p.add_argument("--both-candidates", action="store_true")
    p.add_argument("--wdt-trace", action="store_true",
                   help="Require watchdog trace event from candidate insertion only")
    p.add_argument("--expect-ptea-boundary", action="store_true",
                   help="Assert the exact watchdog-only boundary, not for the separate PTEA experiment")
    p.add_argument("--record-modeled-mmio", action="store_true",
                   help="For the optional follow-on, observe the CPU result of modeled reads and pre-step guards")
    p.add_argument("--verify-ptea-follow-on", type=Path, metavar="WDT_ONLY_RECEIPT",
                   help="Assert identical WDT-only prefix and the exact bounded external read after modeled PTEA")
    p.add_argument("--budget", type=int, default=48000)
    args = p.parse_args()
    req(args.stock_qemu or args.candidate_qemu, "supply at least one local emulator")
    req(0 < args.budget <= 96000, "budget outside probe scope")
    req(version("pypcode") == "3.3.3", "PyPcode 3.3.3 required")
    import pypcode
    ctx = pypcode.Context("SuperH4:LE:32:default")
    img = Input(args)
    with tempfile.TemporaryDirectory(prefix="nk-wdt-boundary-", dir="/tmp") as base:
        td = Path(base)
        deliveries = img.prepare(td)
        records = {}
        for name, qemu in (("baseline", args.stock_qemu), ("watchdog_candidate", args.candidate_qemu)):
            if qemu is None:
                continue
            qemu = qemu.resolve()
            records[name] = {}
            for j, c in enumerate(CANDIDATES if args.both_candidates else CANDIDATES[:1]):
                d = td / f"{name}{j}"
                d.mkdir()
                records[name][hx(c)] = probe(str(qemu), args.qemu_data, ctx, img, d, deliveries, c, args.budget,
                                             args.wdt_trace and name == "watchdog_candidate",
                                             args.record_modeled_mmio and name == "watchdog_candidate")
    if "baseline" in records:
        for r in records["baseline"].values():
            req(r["stop_category"] == "QEMU_process_SIGABRT" and r["stop_PC_last_paused"] == "0xAC1F3D5E"
                and r["stop_address"] == "0xFFC0000C" and r["watchdog_write_return_count"] == 0,
                f"baseline did not reproduce expected WTCSR stop: {r}")
    if "watchdog_candidate" in records and args.wdt_trace:
        intended = [("WTCSR", "0x0000A500", True),
                    ("WTCSR", "0x0000A505", True),
                    ("WTCNT", "0x00005A00", True)]
        for r in records["watchdog_candidate"].values():
            seen = [(a["register"], a["value"], a["keyed"])
                    for a in r["independent_QEMU_WDT_model_write_trace"]]
            req(seen == intended, f"no independent keyed watchdog witness: {seen}")
    if "baseline" in records and "watchdog_candidate" in records:
        for c, r in records["baseline"].items():
            req(r["transitions_before_first_WTCSR_sha256"] ==
                records["watchdog_candidate"][c]["transitions_before_first_WTCSR_sha256"],
                "different pre-WTCSR execution paths, not a controlled comparison")
    if args.expect_ptea_boundary:
        req("watchdog_candidate" in records and args.wdt_trace,
            "candidate and independent WDT trace are required for the watchdog-only witness")
        for c, r in records["watchdog_candidate"].items():
            last = r["standard_register_access_intents_and_returns"][-1]
            romhdr = r["initial_ROMHDR_RAM_readback"]
            first_ram = r["first_native_RAM_write"]
            req(r["stop_category"] == "QEMU_process_SIGABRT"
                and r["stop_PC_last_paused"] == "0x8C1F3EE0" and r["stop_address"] == "0xFF000034"
                and last["register"] == "PTEA" and last["direction"] == "read" and last["width"] == 4
                and not last["did_return_to_debugger"]
                and any("long read to SH7750_PTEA_A7" in msg for msg in r["diagnostics"]),
                f"{c} did not reproduce the PTEA emulator stop")
            req(romhdr and romhdr["agrees_with_GENESIS002_isolated_ROMHDR_reference"]
                and romhdr["physical_writes_recorded_by_this_guest"] and first_ram
                and first_ram["physical"] == "0x0D4F17DC",
                f"{c} did not reproduce the guest-written ROMHDR span")
    if args.verify_ptea_follow_on:
        req("watchdog_candidate" in records and args.wdt_trace and args.record_modeled_mmio,
            "candidate, WDT trace and modeled-MMIO readback required")
        earlier = json.loads(args.verify_ptea_follow_on.read_bytes())
        req(earlier["exact_authorized_input_sha256"] == PINS
            and earlier["covered_area3_load_map_sha256"] == img.map_hash, "paths used different ROM ranges")
        for c, r in records["watchdog_candidate"].items():
            wdt = earlier["runs"]["watchdog_candidate"][c]
            req(wdt["stop_PC_last_paused"] == "0x8C1F3EE0" and wdt["stop_address"] == "0xFF000034"
                and wdt["stop_category"] == "QEMU_process_SIGABRT"
                and wdt["pc_transition_trace_sha256"] == r["transitions_before_PTEA_read_sha256"]
                and wdt["initial_ROMHDR_RAM_readback"] == r["initial_ROMHDR_RAM_readback"],
                f"{c} did not reproduce the exact executed WDT-only prefix")
            measured = [a for a in r["completed_modeled_MMIO_readbacks"] if a["register"] == "PTEA"]
            spill = r["PTEA_old_value_guest_RAM_spill"]
            first_guard = r["guard_blocked_memory_intent"]
            req(len(measured) == 1 and measured[0]["pc"] == "0x8C1F3EE0" and spill
                and spill["value"] == measured[0]["register_readback"]
                and any(a["register"] == "PTEA" and a["direction"] == "write"
                        and a["pc"] == "0x8C1F3EE8" and a["value_before_execution"] == "0x0000000D"
                        and a["did_return_to_debugger"]
                        for a in r["standard_register_access_intents_and_returns"]),
                f"{c} did not reproduce the real modeled PTEA transaction")
            req(r["stop_category"] == "pre_external_access_read" and r["stop_PC_last_paused"] == "0x8C1F4960"
                and first_guard == dict(instruction_pc="0x8C1F4960", virtual_address="0xB2000000",
                                        width=1, direction="read", blocked_before_QEMU_step=True),
                f"{c} did not reach the exact guarded external access")
    print(json.dumps(dict(
        scope="bounded stock NK execution after an explicit debugger PC transfer on generic R2D; not OEM reset",
        exact_authorized_input_sha256=PINS,
        loaded_area3_range_count=len(img.ranges),
        loaded_area3_bytes=sum(z-a for a,z in img.ranges),
        covered_area3_load_map_sha256=img.map_hash,
        no_CD_or_OEM_flash=True,
        runs=records,
        release="NO_GO",
    ), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
