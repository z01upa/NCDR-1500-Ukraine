#!/usr/bin/env python3
"""Bounded readback of the ordinary TMU0/TMU1 clock on two stock R2D builds."""
from argparse import ArgumentParser
from contextlib import contextmanager
from fractions import Fraction
from hashlib import file_digest, sha256
from importlib.util import spec_from_file_location, module_from_spec
import json
import os
from pathlib import Path
import re
import select
import struct
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep

BASE = "712d4f60d86d3ce3b36453929fe5386ffc755605"
STATUS = "BLOCKER 001 / NO_GO"
AREA = Path("research/omega-native-open-blocker-001")
HERE = Path(__file__).resolve().parent
ASM = HERE / "tmu_pair_018.S"
VM_REC = 0x0C008000
VM_PACKET = struct.Struct("<16I")
VM_FIELDS = (
    "magic", "done", "irq_count", "tstr_after",
    "tcor0", "tcor1",
    "event_first", "tcr_entry_first", "tcr_after_ack_first", "running_on_first",
    "event_second", "tcr_entry_second", "tcr_after_ack_second", "running_on_second",
    "tcnt0_after_8ms_instruction_budget", "tcnt1_after_8ms_instruction_budget",
)
PINS = {
    "qtest-11.1.4": "22438832e0af7be5aec05694153e92a06d1a45b2a96700dd74072a47c46906e8",
    "10.0.13": "ed81093a5dd25410ee2afbeb39dd6ace2699752316879383835c2b5eb2afeecd",
    "11.1.4": "2b803ed06db66d7525a935561c2e894a1d99e4c014b563b71e0cf5bedd41487a",
    "as": "f04bd9ca808704c0a4a53294430ae80457276d57502aa8c55d010971b406543e",
    "ld": "85db582f731e236d6668ed6e03c7830e05612e6ab30208b907b686ec2a8c6ac1",
    "objcopy": "193a64550eaf1488ef19a02c9c1c4899f6c699b4caa7d84ed540c72d82f67f08",
}
EMULATOR_SOURCE_PINS = {
    "10.0.13": {
        "hw/sh4/sh7750.c": "15af845f54d79f07443982d9cbce8eebac144e347a4bd5ea757c281b486bc3bb",
        "hw/timer/sh_timer.c": "1184e6d17710923632e39cb81756a49fafed18506bc54de71a55b1711077fcf4",
    },
    "11.1.4": {
        "hw/sh4/sh7750.c": "d69060de8c42da410142414476e4330bbdb46bdef28a621b38249aa30af820d4",
        "hw/timer/sh_timer.c": "55bfbc737a1e3dd316d18436425b745e63a57ff60c213dc53556c11e3adea959",
    },
}
HISTORY_FILES = {
    "board": "genesis_003/board_dependencies.json",
    "reset": "genesis_003/reset.stock.json",
    "bus": "genesis_003/bus_contract.json",
    "isolated_kernel": "omega_absolute_010/system-core/QEMU-CORE-010.json",
    "r2d_optical_017": "omega_absolute_017/platform/R2D-CF-IRQ-017.json",
    "offline_provider_017": "omega_absolute_017/provider/PROVIDER-ORDINARY-APIS-017.json",
}
SOURCE_LINKS = {
    "renesas_sh7751r_clock_and_timer": "https://www.renesas.com/en/document/mah/sh7751-group-sh7751r-group-users-manual-hardware",
    "microsoft_historical_tools": "https://news.microsoft.com/source/1999/09/28/microsoft-announces-availability-of-windows-ce-platform-builder-2-12/",
    "microsoft_bsp_contract": "https://download.microsoft.com/download/6/7/2/672327A4-CACD-4B9E-9C40-CB5223CB8F3D/WINCE_Min_Requirements_BSP.pdf",
    "qtest_protocol": "https://qemu.readthedocs.io/en/master/devel/testing/qtest.html#qtest-protocol",
    "mame_0_286_tmu": "https://github.com/mamedev/mame/blob/ca48656c92325c821b85984952e96241d60c7aef/src/devices/cpu/sh/sh4tmu.cpp",
}
TMU = 0x1fd80000
FRQCR = 0x1fc00000
CH = ((8, 12, 16), (20, 24, 28))
TSTR = 4
NS = 1_000_000_000
STOCK_PHI_HZ = 60_000_000
CPUS = ("sh7751r", "sh7785")
# Both synthetic controls use documented channel registers and unchanged devices.
# Each triplet is (channel reload, documented divisor, interrupt enable).
SLOW = ((50624, 16, True), (134999, 4, True))
SWAPPED = ((37499, 16, True), (179999, 4, True))
TCR_UNF = 1 << 8
TCR_UNIE = 1 << 5
FIRST_WITH_81 = 10_000_000


def need(ok, why):
    if not ok:
        raise ValueError(why)


def file_sha(path):
    with Path(path).open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def check_binary(path, key):
    need(file_sha(path) == PINS[key], "unexpected executable hash: " + key)
    return path


def git(repo, *args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(repo), *args], timeout=20)


def scope_from_base(repo):
    # These are evidence objects pinned by the history commit, not mutable checkout text.
    need(git(repo, "rev-parse", "HEAD").decode("ascii").strip() == BASE,
         "exact OMEGA 017 base required")
    d, sources = {}, {}
    for key, name in HISTORY_FILES.items():
        raw = git(repo, "show", f"{BASE}:{AREA / name}")
        d[key] = json.loads(raw)
        sources[key] = {"path": name, "sha256": sha256(raw).hexdigest()}
    board, reset, bus, kernel, optical = (
        d[k] for k in ("board", "reset", "bus", "isolated_kernel", "r2d_optical_017"))
    clk = board["clock_ram_only"]
    need(clk["reload"] == SLOW[0][0] and clk["firmware_clock_hypothesis_hz"] == 81_000_000,
         "historical calculation does not match the authored measurement input")
    need(not board["irq_delivered"] and not board["oem_startup_observed"]
         and not reset["actual_handoff_proved"] and not bus["physical_register_replies_observed"],
         "do not treat OEM parameter/board intent as measured silicon")
    need(not kernel["kernel_session_cold_oem"] and not kernel["w32a_registered"]
         and kernel["new_guest_evidence"]["actual_scheduler_dispatch"]
         and kernel["new_guest_evidence"]["genuine_lock_and_tid_consumer"],
         "OMEGA 010 scope drift")
    need(optical["cold_oem_windows_ce"] is False and optical["optical_difference"][
        "different_apertures_and_event_key"], "missing historical isolated optical comparison")
    return sources, clk, optical["optical_difference"]


def period(reload, divisor, pclk_hz):
    """Documented zero-to-underflow semantics; exact rational nanoseconds."""
    need(type(reload) is int and 0 <= reload <= 0xFFFFFFFF, "bad TCOR size")
    need(type(divisor) is int and divisor in (4, 16, 64, 256, 1024),
         "only documented internal divisors")
    need(type(pclk_hz) is int and pclk_hz > 0, "positive integer peripheral clock required")
    return Fraction((reload + 1)*divisor*NS, pclk_hz)


def estimate_tick_rate(delta, dt_ns, divisor):
    return (Fraction((delta-1)*divisor*NS, dt_ns),
            Fraction((delta+1)*divisor*NS, dt_ns))


def ideal_remaining(reload, divisor, pclk, elapsed_ns):
    return (reload - int(Fraction(elapsed_ns*pclk, NS*divisor))) % (reload+1)


class QTest:
    """QTest over pipes; only the timer test's documented normal operations."""
    def __init__(self, proc):
        self.p = proc
        self.buf = bytearray()
        self.clock = None

    def line(self):
        end = monotonic() + 8
        while b"\n" not in self.buf:
            delay = max(0, end-monotonic())
            need(select.select([self.p.stdout], [], [], delay)[0], "QTest receive timed out")
            data = os.read(self.p.stdout.fileno(), 4096)
            need(bool(data), "unexpected QTest EOF")
            self.buf.extend(data)
            need(len(self.buf) < 65536, "QTest frame bound exceeded")
        line, self.buf = self.buf.split(b"\n", 1)
        return line.decode("ascii")

    def call(self, *words):
        payload = (" ".join(map(str,words))+"\n").encode("ascii")
        self.p.stdin.write(payload)
        self.p.stdin.flush()
        while True:
            line = self.line()
            if line.startswith("IRQ "):
                continue
            parts = line.split()
            need(bool(parts) and parts[0] == "OK", "QTest command failed: "+line)
            return parts[1:]

    @staticmethod
    def number(parts):
        need(len(parts) == 1 and re.fullmatch(r"(?:0x[0-9a-fA-F]+|[0-9]+)", parts[0]),
             "QTest response lacks a numeric value")
        return int(parts[0], 0)

    def write(self, width, addr, value):
        need(self.call("write"+width, hex(addr), hex(value)) == [], "unexpected QTest write response")

    def read(self, width, addr):
        return self.number(self.call("read"+width, hex(addr)))

    def step(self, delta_ns):
        need(type(delta_ns) is int and delta_ns >= 0, "only monotone virtual time")
        now = self.number(self.call("clock_step", delta_ns))
        if self.clock is not None:
            need(now-self.clock == delta_ns, "QTest virtual time changed by incorrect amount")
        self.clock = now
        return now


@contextmanager
def qmachine(command, where, env):
    with (where/"stderr").open("wb") as err:
        p = subprocess.Popen(command, cwd=where, env=env, stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=err)
        try:
            yield QTest(p)
        except (OSError, ValueError, RuntimeError) as exc:
            detail = (where/"stderr").read_text(errors="replace")[-1200:]
            raise ValueError(str(exc)+": "+detail) from exc
        finally:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=3)
            p.stdin.close()
            p.stdout.close()


def initialize(q, case):
    q.write("b", TMU+TSTR, 0)
    for ch, (reload, divisor, irq) in zip(CH, case, strict=True):
        cor, cnt, tcr = (TMU+i for i in ch)
        q.write("w", tcr, (TCR_UNIE if irq else 0) | (0 if divisor==4 else 1))
        q.write("l", cor, reload)
        q.write("l", cnt, reload)
    need(all(r == q.read("l", TMU+addr[0]) == q.read("l", TMU+addr[1])
             for addr,(r,_,_) in zip(CH,case,strict=True)), "incorrect initial register readback")
    q.write("b", TMU+TSTR, 3)


def snapshot(q, t):
    return {"ns":t, "tstr":q.read("b",TMU+TSTR), "channels": [
        {"counter":q.read("l",TMU+cnt), "reload":q.read("l",TMU+cor),
         "status":q.read("w",TMU+tcr)} for cor,cnt,tcr in CH]}


def timeline(q, t0, times):
    result = []
    for t in times:
        delta=t-(q.clock-t0)
        need(delta >= 0,"timeline is not monotone")
        if delta:
            q.step(delta)
        result.append(snapshot(q,t))
    return result


def wrapped(row, c):
    return bool(row["channels"][c]["status"] & TCR_UNF)


def period_window(rows, channel):
    # The event is detected independently of the decrement estimate. This
    # uses the ordinary documented latch with source enable. QTest itself
    # does not fetch any instruction or accept any vector.
    at = next(i for i,r in enumerate(rows) if wrapped(r,channel))
    need(at > 0, "timer underflow expected between two observations")
    lo,hi = rows[at-1]["ns"], rows[at]["ns"]
    need(lo < hi and rows[at]["channels"][channel]["counter"] >
         rows[at-1]["channels"][channel]["counter"], "status not paired with actual reload")
    return [lo,hi]


def check_clock(rows, case):
    need(all(len(x["channels"])==2 and x["tstr"]==3 for x in rows),
         "malformed observation or unexpectedly stopped virtual device")
    result = []
    for channel, (reload, divisor, _) in enumerate(case):
        need(all(r["channels"][channel]["reload"] == reload for r in rows),
             "unexpected change of timer constant")
        before, after = rows[0], next(r for r in rows if r["ns"] == 8_000_000)
        delta = before["channels"][channel]["counter"]-after["channels"][channel]["counter"]
        f_lo,f_hi = estimate_tick_rate(delta, after["ns"]-before["ns"], divisor)
        need(f_lo <= STOCK_PHI_HZ <= f_hi and not f_lo <= 81_000_000 <= f_hi,
             "decrement control does not distinguish clock hypotheses")
        lo, hi = period_window(rows,channel)
        expected = period(reload,divisor,STOCK_PHI_HZ)
        # QEMU uses integer/fractional virtual deadlines; permit a single
        # timer tick. Delivery into a CPU is deliberately checked separately.
        slack = Fraction(divisor*NS, STOCK_PHI_HZ)
        need(lo <= expected+slack and expected-slack <= hi and hi-lo <= 2000,
             "timer underflow timing disagrees with ordinary R2D counter model")
        result.append({
            "counter_delta_at_8ms": delta, "divisor": divisor, "expected_60mhz_period_ns": int(expected),
            "inferred_Pclk_Hz_interval_from_count_delta":
                [[f_lo.numerator,f_lo.denominator],[f_hi.numerator,f_hi.denominator]],
            "reload_underflow_ns_interval": [lo,hi],
        })
    return result


def active_periods(q, case):
    t0 = q.step(1)
    initialize(q,case)
    expected = [int(period(r,d,STOCK_PHI_HZ)) for r,d,_ in case]
    times = sorted({0,8_000_000,FIRST_WITH_81,
                    *(p + b for p in expected for b in (-1000,0,1000))})
    rows = timeline(q,t0,times)
    return {"observed":rows, "calibration":check_clock(rows,case)}


def pause_and_reload(q):
    t0 = q.step(1)
    case = ((0x33333,16,True),(0x44444,4,True))
    initialize(q,case)
    rows = timeline(q,t0,(0,1_000_000))
    q.write("b",TMU+TSTR,2)
    rows.extend(timeline(q,t0,(1_000_000,3_000_000)))
    q.write("b",TMU+TSTR,3)
    rows.extend(timeline(q,t0,(3_000_000,4_000_000)))
    values = [[c["counter"] for c in r["channels"]] for r in rows]
    need([r["tstr"] for r in rows] == [3,3,2,2,3,3], "bad channel stop/resume readback")
    need(values[1][0]==values[2][0]==values[3][0]
         and 0 <= values[3][0]-values[4][0] <= 1
         and abs(values[4][0]-values[5][0]-3750)<=1,
         "stopping/resuming channel 0 exceeded the observed one-count restart boundary")
    need(abs(values[1][1]-values[3][1]-30_000)<=1
         and abs(values[4][1]-values[5][1]-15_000)<=1, "channel 1 transit changed with channel 0")
    # A live write to TCOR1 changes next reload, not the current counter.
    q.write("l",TMU+CH[1][0],42000)
    rows.extend(timeline(q,t0,(4_000_000,18_643_000)))
    live_before,live_after,post_reload = [r["channels"][1] for r in rows[-3:]]
    need(live_before["counter"] == live_after["counter"] and live_after["reload"]==42000
         and post_reload["reload"]==42000 and 0 < post_reload["counter"] < 42000
         and post_reload["status"] & TCR_UNF, "TCOR1 write aliased current count or next reload")
    return rows


def polled_underflow(q):
    # A normal polling-mode compatibility observation: UNIE=0 suppresses
    # the interrupt, not the specification's sticky UNF status bit.
    t0=q.step(1)
    case=((3599,16,True),(14399,4,False))
    initialize(q,case)
    before,after=timeline(q,t0,(959_000,961_000))
    need(all(after["channels"][i]["counter"]>before["channels"][i]["counter"] for i in range(2))
         and not any(wrapped(before,i) for i in range(2))
         and wrapped(after,0), "test did not independently observe both counter reloads")
    return {
        "observed_before":before, "observed_after":after,
        "documented_UNF_independent_of_UNIE":True,
        "actual_polling_UNF_set":wrapped(after,1)
    }


def qtest_contract(q):
    frq = q.read("w",FRQCR)
    slow = active_periods(q,SLOW)
    q.write("b", TMU+TSTR,0)
    fast = active_periods(q,SWAPPED)
    q.write("b", TMU+TSTR,0)
    pause = pause_and_reload(q)
    q.write("b", TMU+TSTR,0)
    polling = polled_underflow(q)
    q.write("b", TMU+TSTR,0)
    return {
        "FRQCR_readback_only":frq, "reference_reload":slow, "matched_10ms_counterfactual":fast,
        "channel_pause_resume_and_TCOR_update":pause, "polling_UNF":polling,
    }


def build_fixture(toolchain, work, case, env):
    tools = {t:check_binary(toolchain/"usr"/"bin"/("sh4-linux-gnu-"+t),t)
             for t in ("as","ld","objcopy")}
    for argv in (
        (tools["as"],"--isa=sh4","-little","--defsym",f"TCOR0={case[0][0]}",
         "--defsym",f"TCOR1={case[1][0]}",str(ASM),"-o","guest.o"),
        (tools["ld"],"-EL","-Ttext=0xa0000000","--entry=_start","guest.o","-o","guest.elf"),
        (tools["objcopy"],"-O","binary","-j",".text","guest.elf","guest.code"),
    ):
        subprocess.run(argv,cwd=work,env=env,check=True,capture_output=True,timeout=20)
    raw = (work/"guest.code").read_bytes()
    need(0x600 < len(raw) < 0x1000, "unexpected authored guest size")
    flash = work/"guest.flash"
    flash.write_bytes(raw.ljust(16<<20,b"\xff"))
    return flash, {"bytes":len(raw), "sha256":sha256(raw).hexdigest()}


def check_guest(raw, case, reset):
    need(len(raw)==VM_PACKET.size, "partial authored guest packet")
    v = dict(zip(VM_FIELDS,VM_PACKET.unpack(raw),strict=True))
    need((v["magic"],v["done"],v["irq_count"],v["tstr_after"]) == (0x38554d54,1,2,0),
         "guest did not independently observe both timer events")
    need([v["tcor0"],v["tcor1"]] == [case[0][0],case[1][0]], "guest timer constants differ")
    # Executed guest observation: fixed 125000 DT/BF pairs at shift=5
    # give 8 ms (plus the few stated instructions around MMIO).
    for ch in range(2):
        count=v[f"tcnt{ch}_after_8ms_instruction_budget"]
        reload,divisor,_=case[ch]
        want=ideal_remaining(reload,divisor,STOCK_PHI_HZ,8_000_000)
        need(abs(count-want)<=9,"guest counter disagrees with its fixed 8ms instruction budget")
    order = sorted(range(2),key=lambda c:period(case[c][0],case[c][1],STOCK_PHI_HZ))
    for i,pos in enumerate(("first","second")):
        ch=order[i]
        expected_tcr=TCR_UNIE+(1 if ch==0 else 0)
        need((v["event_"+pos],v["tcr_entry_"+pos],v["tcr_after_ack_"+pos]) ==
             (0x400+ch*0x20,expected_tcr|TCR_UNF,expected_tcr), "guest timer vector or acknowledgement mismatch")
        need(v["running_on_"+pos] == (3 if i==0 else 3 & ~(1<<order[0])),
             "guest's independent channel stop is not reflected in TSTR")
    return {"reset_pc":hex(reset),"registers":v,
            "event_order":[hex(v["event_first"]),hex(v["event_second"])],
            "ordinary_guest_completed":True,
            "icount_shift_ns":32,"calibration_loop_instructions":250000}


def qmp_helper(repo):
    # Exact immutable OMEGA 017 public transport, reused without writing to it.
    d = repo/AREA/"omega_absolute_017"/"platform"
    module_path = d/"r2d_cf_irq_017.py"
    expected = sha256(git(repo,"show",f"{BASE}:{module_path.relative_to(repo)}")).hexdigest()
    dep_path = d/"oem_dependencies_017.py"
    dep_expected = sha256(git(repo,"show",f"{BASE}:{dep_path.relative_to(repo)}")).hexdigest()
    need(file_sha(module_path)==expected and file_sha(dep_path)==dep_expected,
         "modified public OMEGA 017 transport")
    import sys
    saved=sys.dont_write_bytecode
    sys.dont_write_bytecode=True
    sys.path.insert(0,str(d))
    try:
        spec = spec_from_file_location("omega017_qmp_public",module_path)
        m = module_from_spec(spec)
        spec.loader.exec_module(m)
        return m, expected
    finally:
        sys.path.pop(0)
        sys.dont_write_bytecode=saved


def executed_guest(helper, cmd, flash, where, case, env):
    command=cmd+["-S","-qmp","stdio","-no-reboot","-icount","shift=5,align=off,sleep=off",
                 "-drive", f"if=pflash,index=0,format=raw,readonly=on,file={flash}"]
    path=where/"receipt.bin"
    with helper.machine(command,where,env) as q:
        reset=q.pc()
        q.call("cont")
        for _ in range(120):
            q.call("pmemsave",val=VM_REC,size=VM_PACKET.size,filename=str(path))
            raw=path.read_bytes()
            if len(raw)==VM_PACKET.size and VM_PACKET.unpack_from(raw)[1]:
                break
            sleep(.02)
        else:
            raise ValueError("authored timer guest did not finish")
        q.call("stop")
    return check_guest(raw,case,reset)


def make_report(sources, clock, optical, stock_windows, runs, fixture, helper_hash):
    sample=stock_windows["reference_reload"]
    measured=sample["calibration"][0]["reload_underflow_ns_interval"]
    k10=next(x for x in sample["observed"] if x["ns"] == FIRST_WITH_81)
    candidate=clock["firmware_clock_hypothesis_hz"]
    target=int(period(clock["reload"],16,candidate))
    need(not wrapped(k10,0) and k10["channels"][0]["counter"]>0 and measured[0]>target,
         "reference clock counterfactual not independently falsified")
    alternative=stock_windows["matched_10ms_counterfactual"]["calibration"][0]["reload_underflow_ns_interval"]
    need(alternative[0]<=target<=alternative[1],
         "10ms engine uses another unsourced default")
    return {
        "schema":"OMEGA018.r2d-TMU-clock.v1", "status":STATUS, "exact_base":BASE,
        "evidence_objects":sources, "public_source_links":SOURCE_LINKS,
        "source_code_pins":EMULATOR_SOURCE_PINS, "public_qmp_transport_sha256":helper_hash,
        "authored_program":{"assembly_sha256":file_sha(ASM), **fixture},
        "runner_sha256":file_sha(__file__),
        "runs":runs, "qtest_r2d_shared_register_observations":stock_windows,
        "hypothesis":{
            "clock_081_implied_by_oem_software_parameter_also_holds_in_tested_r2d":"refuted",
            "both_guest_vectors_use_different_programmed_sources":"confirmed on authored R2D only",
            "TMU_frequency_difference_caused_OMEGA010_stop":"unresolved; no causal OEM replay",
        },
        "clock_evidence": {
            "firmware_calculation_not_physical_measurement":{"nominal_ns":target,
                "Pclk_Hz_assumption":candidate,"reload":clock["reload"],"divisor":16},
            "observed_R2D_underflow_interval_ns":measured,
            "R2D_count_at_expected_81MHz_deadline":k10["channels"][0]["counter"],
            "R2D_ordinary_counterfactual_reload_37499_ns":alternative,
            "simulation_nominal_ratio":[27,20],
            "timing_only_no_analogue_measurement":True,
        },
        "compatibility_matrix": {
            "reset_and_area3": {
                "OEM":"authorized matching reset/handoff and initial BSC/RAM state still absent",
                "scope":"earliest missing cold-start prerequisite; no bootstrap guessed"},
            "clock_and_timer":{
                "R2D":"60 MHz equivalent; normal vectors 0x400/0x420; scope virtual TMU plus isolated author guest",
                "OEM":"81 MHz is a prior software parameter, not measured; physical clock and real handler timing unknown",
                "separation":"early timebase contract, independent of optical transport and prior isolated exception"},
            "external_inputs_bus_and_uart":{
                "OEM":"static transaction intents, not observed hardware values; matching revision documentation missing",
                "scope":"early platform inputs; not equivalent to open R2D memory apertures"},
            "optical_interrupt_and_registers":{
                "historical_017":optical,
                "scope":"additional prerequisite for media/CDFS; not necessary to independently read an OEM ROM file"},
            "live_system_thread_and_services":{
                "OEM":"last confirmed state is detached NK create/schedule and genuine thread consumer (010); full OEM session unconfirmed",
                "dependencies":"ordinary thread/lifecycle→FILESYS/W32A→same-handle full-ROM read; separate optical mount→Data Manager"},
            "matching_oem_BSP_or_booted_session":{
                "status":"not found in reviewed primary sources",
                "need":"legal matching NCDR revision and documented clocks, reset/hand-off, bus/peripherals, or already running supported OEM read-only session",
                "not_equivalent":["SH4 QEMU target, Linux", "MAME Dreamcast", "historical generic Platform Builder version"],
            },
        },
        "live_Windows_CE":False, "live_W32A":False, "live_Data_Manager":False,
        "new_gate_credits":[], "physical_tests":0,
    }


def run(repo, tools10, tools11):
    sources,clock,optical=scope_from_base(repo)
    helper,helper_hash=qmp_helper(repo)
    env=dict(os.environ,LC_ALL="C")
    env["LD_LIBRARY_PATH"]=":".join(str(root/d) for root in (tools10,tools11)
                             for d in ("usr/lib/x86_64-linux-gnu","lib/x86_64-linux-gnu"))
    with TemporaryDirectory(prefix="omega018-authored-tmu-") as tmp:
        work=Path(tmp)
        authored={}
        for name,case in (("normal",SLOW),("swapped_timing",SWAPPED)):
            here=work/name
            here.mkdir()
            authored[name]=build_fixture(tools10,here,case,env)
        shared=None
        runs={}
        for ver,root in (("10.0.13",tools10),("11.1.4",tools11)):
            binary=check_binary(root/"usr"/"bin"/"qemu-system-sh4",ver)
            version=subprocess.check_output([binary,"--version"],env=env,text=True,timeout=10).splitlines()[0]
            need(version.startswith("QEMU emulator version "+ver+" "),"wrong pinned QEMU version")
            runs[ver]={"binary":PINS[ver],"version":version,"cpus":{}}
            for cpu in CPUS:
                here=work/(ver+"-"+cpu)
                here.mkdir()
                cmd=[str(binary), "-M","r2d","-cpu",cpu,"-L",str(root/"usr"/"share"/"qemu"),
                     "-nodefaults","-nic","none","-display","none","-monitor","none","-serial","none"]
                if ver == "11.1.4":
                    module_dir=root/"usr"/"lib"/"x86_64-linux-gnu"/"qemu"
                    check_binary(module_dir/"accel-qtest.so","qtest-11.1.4")
                    with qmachine(cmd+["-accel","qtest","-qtest","stdio","-qtest-log","/dev/null"],
                                  here,dict(env,QEMU_MODULE_DIR=str(module_dir))) as q:
                        observation=qtest_contract(q)
                    shared=observation if shared is None else shared
                    need(observation==shared,"different QTest timer registers across selected CPU models")
                guests={}
                for name,case in (("normal",SLOW),("swapped_timing",SWAPPED)):
                    w=here/name
                    w.mkdir()
                    guests[name]=executed_guest(helper,cmd,authored[name][0],w,case,env)
                runs[ver]["cpus"][cpu]={
                    "qtest_virtual_clock":ver=="11.1.4",
                    "executed_guest_controls":guests,
                }
            if ver == "10.0.13":
                need(not (root/"usr"/"lib"/"x86_64-linux-gnu"/"qemu"/"accel-qtest.so").exists(),
                     "actual package feature set changed")
                runs[ver]["qtest_virtual_clock_note"]="packaged qtest accelerator absent; verified by ordinary TCG guest instead"
            else:
                runs[ver]["qtest_accelerator_module_sha256"]=PINS["qtest-11.1.4"]
    return make_report(sources,clock,optical,shared,runs,{k:v[1] for k,v in authored.items()},helper_hash)


def main():
    parser=ArgumentParser(description=__doc__)
    for arg in ("repo","toolchain-root","comparison-root"):
        parser.add_argument("--"+arg,required=True,type=lambda value:Path(value).resolve())
    args=parser.parse_args()
    try:
        print(json.dumps(run(args.repo,args.toolchain_root,args.comparison_root),indent=2,sort_keys=True))
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        parser.exit(2,"OMEGA 018 timer contract failed: "+str(exc)+"\n")


if __name__=="__main__":
    main()
