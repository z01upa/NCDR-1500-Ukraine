#!/usr/bin/env python3
"""Run authored SH-4 instruction/TMU fixtures on QEMU R2D from CPU reset."""
from argparse import ArgumentParser
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import select
import struct
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep

MMU_FIELDS = (
    "magic", "outcome", "mmucr_before", "p1_word_a", "p2_word_a", "p2_word_b",
    "value_a1", "value_a2", "value_b1", "value_b2", "value_a3",
    "expevt", "tea", "spc", "ssr", "vector_offset_high_byte", "pteh", "before_exception_r4_bank",
    "physical_a_after_exception",
)
TMU_FIELDS = (
    "magic", "outcome", "ipra", "tcr_after_first_wait", "irq_count", "irq_count_after_first_wait",
    "tcr_final", "intevt", "ssr_irq_entry", "vbr_seen_in_irq", "tcr_at_irq_entry",
    "tcnt_after_first_wait",
)
MMU_CASES = {
    1: "same_VPN_two_ASIDs",
    2: "nonresident_ASID",
    3: "next_4KiB_page",
    4: "address_translation_disabled",
    5: "invalidate_TLB",
    6: "user_P0_fetch_and_data",
    7: "user_instruction_page_miss",
    8: "initial_page_write",
    9: "shared_1KiB_present_across_ASID_change",
}
TMU_CASES = {
    1: "interrupt_unmasked",
    2: "interrupt_mask_equals_priority",
    3: "interrupt_source_disabled",
    4: "interrupt_priority_zero",
    5: "pending_until_BL_cleared",
    6: "interrupt_mask_above_priority",
    7: "interrupt_full_mask",
}
A, B = 0x11335577, 0x22446688
VBR = 0xA0001000
PHYS_RECEIPT = 0x0C008000
FLASH_CAPACITY = 16 * 1024 * 1024


def build(prefix, family, cid, tmp):
    src = Path(__file__).with_name("emu_" + family + ".S")
    obj, elf, binary, flash = (tmp / f for f in ("case.o", "case.elf", "case.bin", "case.pflash"))
    commands = [
        [prefix+"as", "-little", "--isa=sh4", "--defsym", f"CASE={cid}", str(src), "-o", str(obj)],
        [prefix+"ld", "-EL", "-Ttext=0xa0000000", "--entry=_start", str(obj), "-o", str(elf)],
        [prefix+"objcopy", "-O", "binary", "-j", ".text", str(elf), str(binary)],
    ]
    for argv in commands:
        subprocess.run(argv, check=True)
    payload = binary.read_bytes()
    flash.write_bytes(payload.ljust(FLASH_CAPACITY, b"\xff"))
    symbols = subprocess.check_output([prefix+"nm", "--defined-only", str(elf)], text=True)
    sym = {label: int(value, 16) for value, label in re.findall(
        r"^([0-9a-f]+) [A-Za-z] (\w+)$", symbols, flags=re.M)}
    return flash, {"bytes": len(payload), "sha256": sha256(payload).hexdigest()}, sym


class Channel:
    def __init__(self, proc):
        self.proc = proc
        self.reader = proc.stdout.fileno()
        self.pending = b""
        greeting = self.line()
        if "QMP" not in greeting:
            raise ValueError("unexpected QMP greeting")
        self.call("qmp_capabilities")

    def line(self):
        end = monotonic()+8
        while b"\n" not in self.pending:
            if remaining := end-monotonic():
                ready, _, _ = select.select([self.reader], [], [], max(0,remaining))
                if ready:
                    data = os.read(self.reader, 65536)
                    if not data:
                        raise RuntimeError("QMP stream closed")
                    self.pending += data
                    continue
            raise TimeoutError("QMP receive timeout")
        data, self.pending = self.pending.split(b"\n",1)
        return json.loads(data)

    def call(self, execute, **arguments):
        raw = json.dumps(dict(execute=execute, arguments=arguments)).encode()+b"\n"
        self.proc.stdin.write(raw)
        self.proc.stdin.flush()
        while True:
            response = self.line()
            if "return" in response:
                return response["return"]
            if "error" in response:
                raise RuntimeError(f"QMP {execute}: {response['error']}")

    def pc(self):
        regs = self.call("human-monitor-command", **{"command-line": "info registers"})
        match = re.search(r"\bPC\s*=\s*(?:0x)?([a-fA-F0-9]+)", regs, re.I)
        if not match:
            raise ValueError(f"QMP had no SH-4 program counter: {regs!r}")
        return int(match[1], 16)


def trial(args, family, cid, tmp):
    flash, input_blob, sym = build(args.binutils_prefix, family, cid, tmp)
    fields = MMU_FIELDS if family == "mmu" else TMU_FIELDS
    struct_model = struct.Struct("<" + "I" * len(fields))
    state_file, err = tmp / "state.dat", tmp / "stderr.log"
    opts = [args.qemu, "-M", "r2d", "-no-reboot", "-nodefaults", "-nic", "none",
            "-display", "none", "-monitor", "none", "-serial", "none", "-qmp", "stdio",
            "-S", "-icount", f"shift={args.icount_shift},align=off,sleep=off",
            "-drive", f"if=pflash,index=0,format=raw,readonly=on,file={flash}"]
    if args.qemu_data:
        opts += ["-L", args.qemu_data]
    with err.open("wb") as stderr:
        p = subprocess.Popen(opts, stdout=subprocess.PIPE, stdin=subprocess.PIPE, stderr=stderr)
    try:
        q = Channel(p)
        reset = q.pc()
        if reset != 0xA0000000:
            raise ValueError("CPU did not start at hardware reset PC")
        q.call("cont")
        for i in range(120):
            q.call("pmemsave", val=PHYS_RECEIPT, size=struct_model.size, filename=str(state_file))
            obs = dict(zip(fields, struct_model.unpack(state_file.read_bytes())))
            if obs["outcome"]:
                break
            sleep(0.01)
        else:
            raise TimeoutError(f"no guest completion at PC {q.pc():x}; last packet {obs!r}")
        q.call("stop")
    except (RuntimeError, TimeoutError, ValueError) as e:
        raise RuntimeError(f"{family}/{cid}: {e}; emulator stderr: {err.read_text()}") from e
    finally:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
    if obs["magic"] != (0x47334D4D if family == "mmu" else 0x4733544D):
        raise ValueError("not authored test receipt")
    return {"case":cid, "reset_pc":reset, "authored_fixture":input_blob, "observed":obs,
            "documented_controls":(mmu_checks(cid, obs, sym) if family=="mmu" else tmu_checks(cid, obs))}


def mmu_checks(cid, d, sym):
    c = {
        "three_untranslated_alias_checks": [d[x] for x in ("p1_word_a", "p2_word_a", "p2_word_b")] == [A,A,B],
        "translation_mode_readback": d["mmucr_before"] & 0x105 == (0 if cid==4 else 1),
    }
    if cid==1:
        c["same_address_distinct_ASID_and_repeat_switch"] = d["outcome"]==1 and [
            d[x] for x in ("value_a1","value_a2","value_b1","value_b2","value_a3")] == [A,A,B,B,A]
    elif cid==4:
        c["P0_is_direct_with_AT_disabled"] = d["outcome"]==1 and d["value_a1"]==A
    elif cid==9:
        c["1KiB_shared_page_not_filtered_by_ASID"] = d["outcome"]==1 and d["value_a1"]==d["value_a2"]==A
    elif cid in (2,3,5,7):
        if cid==7:
            va, spc = 0x04407500, 0x04407500
        else:
            va, spc = 0x00405024 if cid==3 else 0x00404024, sym["mmu_fault"]
            c["mapped_before_negative"] = d["value_a1"]==A
        c["actual_read_or_fetch_miss"] = (d["outcome"], d["vector_offset_high_byte"], d["expevt"],
            d["tea"], d["spc"]) == (2,4,0x040,va,spc)
        c["fault_VPN_and_context"] = (d["pteh"]&0xfffffcff, d["ssr"]&0x400000f0) == (
            (va&0xfffffc00)|(0x33 if cid==2 else 0x31), 0xf0 if cid==7 else 0x400000f0)
    elif cid==6:
        c["user_fetch_and_data_reach_own_software_trap"] = (
             d["outcome"],d["vector_offset_high_byte"],d["expevt"],
             d["spc"],d["ssr"]&0x400000f0,d["before_exception_r4_bank"]) == (2,1,0x160,0x04406506,0xf0,A)
    else:
        c["initial_write_trap_no_physical_store"] = (
             d["outcome"],d["vector_offset_high_byte"],d["expevt"],
             d["tea"],d["spc"],d["physical_a_after_exception"]) == (2,1,0x080,0x00404024,sym["mmu_fault"],A)
        c["mapped_before_negative"] = d["value_a1"]==A
    return c


def tmu_checks(cid,d):
    irq = cid in (1,5)
    return dict(
        priority_configuration_readback=d["ipra"]==(0 if cid==4 else 0x4000),
        guest_continued_and_stopped_timer=d["outcome"]==1,
        counter_reloaded_independent_of_UNF=63<d["tcnt_after_first_wait"]<=0x3000,
        underflow_flag_set=(d["tcr_at_irq_entry"] if d["irq_count_after_first_wait"] else d["tcr_after_first_wait"])&0x100==0x100,
        phase_1_delivery=d["irq_count_after_first_wait"]==(1 if cid==1 else 0),
        exactly_expected_irq_count=d["irq_count"]==(1 if irq else 0),
        delivery_or_nondelivery_appropriate=(
            (d["intevt"],d["ssr_irq_entry"] & 0x700000f0,d["vbr_seen_in_irq"])==(0x400,0x40000030,VBR)
            and d["tcr_at_irq_entry"]&0x120==0x120 if irq else not d["intevt"]),
        observed_ack_or_pending=(d["tcr_final"]&0x100)==(0 if irq else 0x100),
    )


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("--qemu", default="qemu-system-sh4")
    p.add_argument("--qemu-data")
    p.add_argument("--binutils-prefix",default="sh4-linux-gnu-")
    p.add_argument("--family", choices=("mmu","tmu0","both"), default="both")
    p.add_argument("--case", type=int, help="limit debug run to one fixture in selected family")
    p.add_argument("--icount-shift", type=int, choices=(4,5,6), default=5)
    a=p.parse_args()
    corpus={}
    with TemporaryDirectory(prefix="g3-sh4-authored-") as area:
        d=Path(area)
        for family, cases in (("mmu", MMU_CASES),("tmu0", TMU_CASES)):
            if a.family not in (family,"both"):
                continue
            corpus[family]={name:trial(a,family,cid,d) for cid,name in cases.items()
                            if a.case is None or cid==a.case}
    result={"scope":"authored architectural controls only; no Windows CE or Siemens code/peripheral",
            "qemu":subprocess.check_output([a.qemu,"--version"],text=True).splitlines()[0],
            "binutils":subprocess.check_output([a.binutils_prefix+"as","--version"],text=True).splitlines()[0],
            "icount":f"shift={a.icount_shift},align=off,sleep=off", "families":corpus,
            "all_documented_controls_observed":all(all(row["documented_controls"].values())
                                                  for f in corpus.values() for row in f.values())}
    print(json.dumps(result,sort_keys=True,indent=2))


if __name__=="__main__":
    main()
