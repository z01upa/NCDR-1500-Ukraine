#!/usr/bin/env python3
"""Independent authored SH-4 watchdog controls on a disposable QEMU R2D."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import resource
import select
import signal
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep

FIXTURE = Path(__file__).with_name("wdt_test_probe.S")
FILE_LAYOUT = struct.Struct("<19I")
PHYS_RECEIPT = 0x0C008C00
MAGIC = 0x57445434
CASES = {
    0: "cold_register_defaults", 1: "keyed_P4_roundtrip", 2: "wrong_and_crossed_keys",
    3: "WTCNT_byte_write", 4: "WTCSR_byte_write", 5: "WTCNT_long_write",
    6: "WTCSR_long_write", 7: "Area7_noncacheable_TLB_alias", 8: "stop_freeze_and_resume",
    9: "active_keyed_feed", **{i+10: f"divider_CKS{i}_by_{32<<i}" for i in range(8)},
    18: "interval_IRQ_priority_F", 19: "interval_priority_zero",
    20: "interval_pending_under_BL", 21: "interval_interrupt_repeats_after_ack",
    22: "watchdog_power_on_reset", 23: "watchdog_manual_reset",
}
IS_TEST_BASIC = frozenset(range(18))
FIELDS = (
    "magic", "outcome", "case", "irq_count", "count_0", "csr_0", "count_1", "csr_1",
    "count_2", "csr_2", "count_3_or_csr_at_irq", "csr_3_or_intevt", "count_4_or_iprb_or_ram",
    "csr_4_or_irq_count_held_or_reset_expevt", "exception", "fault_pc",
    "sr_under_BL", "sr_after_release", "ssr_at_irq",
)


def digest(b):
    return sha256(b).hexdigest()


def demand(ok, what):
    if not ok:
        raise ValueError(what)


class PipeClosed(RuntimeError):
    pass


class Qmp:
    def __init__(self, p):
        self.p = p
        self.buf = b""
        self.events = []
        self.event_counts = Counter()
        demand("QMP" in self.receive(), "invalid QMP greeting")
        self.do("qmp_capabilities")

    def receive(self):
        end = monotonic() + 3
        fd = self.p.stdout.fileno()
        while b"\n" not in self.buf:
            if not select.select([fd], [], [], max(0, end-monotonic()))[0]:
                raise TimeoutError("QMP timeout")
            raw = os.read(fd, 65536)
            if not raw:
                raise PipeClosed("QMP EOF")
            self.buf += raw
        ln, self.buf = self.buf.split(b"\n", 1)
        return json.loads(ln)

    def do(self, name, **args):
        req = {"execute": name}
        if args:
            req["arguments"] = args
        try:
            self.p.stdin.write(json.dumps(req).encode()+b"\n")
            self.p.stdin.flush()
        except BrokenPipeError as e:
            raise PipeClosed("QMP broken pipe") from e
        end = monotonic()+10
        while monotonic() < end:
            m = self.receive()
            if "return" in m:
                return m["return"]
            if "error" in m:
                raise RuntimeError(m["error"])
            if m.get("event") in {"RESET","WATCHDOG","SHUTDOWN"}:
                self.event_counts[m["event"]] += 1
                if len(self.events)<8:
                    self.events.append(dict(event=m["event"], data=m.get("data",{})))
        raise TimeoutError("no QMP reply")

    def pc(self):
        s = self.do("human-monitor-command", **{"command-line": "info registers"})
        m = re.search(r"\bpc\s*=\s*(?:0x)?([a-f0-9]+)", s, re.IGNORECASE)
        demand(m is not None, "cannot find SH-4 PC")
        return int(m.group(1), 16)


def build(cid, shift, prefix, root):
    cks = cid-10 if 10 <= cid <= 17 else 0
    loops = ((256 << cks) << 5) >> shift   # same nominal duration for shifts 4, 5, 6
    o, elf, body, pf = [root/n for n in ("fixture.o","fixture.elf","fixture.bin","fixture.pflash")]
    for cmd in (
        [prefix+"as","-little","--isa=sh4","--defsym",f"CASE={cid}","--defsym",f"LOOPS={loops}",str(FIXTURE),"-o",str(o)],
        [prefix+"ld","-EL","-Ttext=0xa0000000","--entry=_start",str(o),"-o",str(elf)],
        [prefix+"objcopy","-O","binary","-j",".text",str(elf),str(body)],
    ):
        subprocess.run(cmd,check=True)
    payload=body.read_bytes()
    pf.write_bytes(payload.ljust(16*1024*1024,b"\xff"))
    sym = {}
    if 3 <= cid <= 6:
        txt=subprocess.check_output([prefix+"nm","--defined-only",str(elf)],text=True)
        sym["wrong_width_pc"] = int(re.search(r"(?m)^([a-f\d]+) \w BadWidthAccess$",txt).group(1),16)
    return pf, {"bytes":len(payload),"sha256":digest(payload),"delay_loop_iterations":loops},sym


def no_core():
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))


def candidate_checks(cid, d, symbols, events, source_clock_hz):
    if d is None:
        return {"genuine_guest_receipt": False}
    outcome=d["outcome"]
    pairs=[(d[a],d[b]) for a,b in (
        ("count_0","csr_0"),("count_1","csr_1"),("count_2","csr_2"),
        ("count_3_or_csr_at_irq","csr_3_or_intevt"),("count_4_or_iprb_or_ram","csr_4_or_irq_count_held_or_reset_expevt"))]
    cnt,csr=zip(*pairs)
    expected_ticks=256*3*32*source_clock_hz/(32*1_000_000_000)
    # 3 instructions per delay-loop iteration; tolerance covers access context
    # and fractional first phase. Not an oscillator measurement on a device.
    def in_time(t):
        return abs(t-expected_ticks)<=3
    c={"genuine_guest_receipt": d["magic"]==MAGIC and d["case"]==cid,
       "documented_guest_completion": outcome==(2 if cid in (22,23) else 1),
       "no_unexpected_guest_vector": d["exception"]==0}
    if cid == 0:
        c["power_on_WTCNT_WTCSR_zero"]=pairs[0]==(0,0)
    elif cid == 1:
        c["both_distinct_keyed_low_byte_readbacks"]=pairs[:2]==[(0x83,0x67),(0x2a,0x05)]
    elif cid == 2:
        c["stopped_values_resist_invalid_keys"]=pairs[:3]==[(0x83,0x67)]*3
        c["following_valid_write_works"]=pairs[3]==(0x2a,0x05)
    elif cid in (3,4,5,6):
        # The manual rules out writes; it does not promise a specific bus
        # return or a particular fault policy for unsupported access widths.
        c["no_unexpected_guest_vector"]=d["exception"]==0 or (
            d["exception"]==0x100 and d["fault_pc"]==symbols["wrong_width_pc"])
        c["illegal_width_cannot_write_either_register"]=pairs[:2]==[(0x83,0x67)]*2
    elif cid == 7:
        c["ordinary_TLB_control_first"]=cnt[4]==0x12453768
        c["Area7_can_read_P4_and_write_back"]=pairs[:3]==[(0x83,0x67),(0x83,0x67),(0x2a,0x05)]
    elif cid == 8:
        c["initial_stop_freeze_then_stop_again"]=pairs[0]==pairs[1]==(0x35,0) and pairs[2]==pairs[3]
        c["increment_under_TME_and_resume_from_retained_count"]=in_time(cnt[2]-0x35) and (
            in_time(cnt[4]-cnt[3]))
        c["TME_remains_clear_after_explicit_stop"]=csr== (0,0,0,0,0)
    elif cid == 9:
        c["keyed_feed_resets_position_without_stopping"]=in_time(cnt[0]-0x35) and (
            in_time(cnt[1]-0x35) and in_time(cnt[2]-cnt[1]))
        c["TME_remains_set_through_feed"]=csr[:3]==(0x80,0x80,0)
    elif 10 <= cid <= 17:
        cks=cid-10
        c["exact_CKS_readback"]=csr[:2]==(0x80|cks,cks)
        c["elapsed_counter_matches_configured_QEMU_clock_and_divisor"]=(
            in_time(cnt[0]-0x35) and in_time(cnt[1]-0x35) and 0<=cnt[1]-cnt[0]<=2)
    elif 18 <= cid <= 21:
        cks=0 if cid==21 else 5
        expected_irq=0 if cid==19 else (2 if cid==21 else 1)
        c["IPRB_guest_readback"]=cnt[4]==(0 if cid==19 else 0xf000)
        c["actual_overflow_without_watchdog_mode"]=(
            cnt[0]<0xf8 and not (csr[0]&0x10) and
            (bool(csr[0]&0x08) if cid in (19,20) else csr[0]==cks))
        c["genuine_interrupt_count"]=d["irq_count"]==expected_irq
        if expected_irq:
            c["correct_INTEVT_and_IOVF_on_irq"]=csr[3]==0x560 and cnt[3]==(0x88|cks)
        else:
            c["no_vector_for_disabled_priority"]=csr[3]==cnt[3]==0
        if cid==20:
            c["held_BL_defers_delivery_until_release"]=csr[4]==0
            sr_bits=0x700000f0 # MD, RB, BL, IMASK, but not DT's T bit
            c["BL_isolated_from_IMASK_and_observed_in_guest_SR_and_SSR"]= (
                d["sr_under_BL"] & sr_bits==0x50000000 and
                d["sr_after_release"] & sr_bits==0x40000000 and
                d["ssr_at_irq"] & sr_bits==0x40000000)
        c["clear_ack_no_pending_overflow"]=csr[2]==cks
        c["not_a_reset"]=not any(v["event"]=="RESET" for v in events)
    elif cid in (22,23):
        stop=0x45 if cid==22 else 0x65
        c["watchdog_mode_precondition"]=pairs[0]==(0xf8,stop)
        # The guest independently proves reset-vector reentry. RSTS=1 does
        # not have to reset all devices or report a machine-wide QMP event.
        if cid==22:
            c["guest_generated_machine_reset_observed_in_qmp"]=any(
                v["event"]=="RESET" and v["data"].get("guest") is True for v in events)
        c["distinct_renesas_reset_kind"]=csr[4]==(0 if cid==22 else 0x20)
        c["internal_reset_preserves_WTCSR_with_WOVF_and_can_clear"]=(
            csr[1]==csr[3]==(stop|0x90) and csr[2]==stop)
        c["WTCNT_continues_while_retained_TME_is_set_after_reset"]=(
            1<=(cnt[3]-cnt[1])<=4)
    return c


def run_case(args,cid):
    with TemporaryDirectory(prefix="sh4-wdt-authored-") as temp:
        root=Path(temp)
        flash, fixture, symbols=build(cid,args.icount_shift,args.binutils_prefix,root)
        err, observation = root/"stderr.txt", root/"scratch.bin"
        cmd=[args.qemu,"-M","r2d","-nodefaults","-nic","none","-display","none",
            "-monitor","none","-serial","none","-qmp","stdio","-S",
            "-icount",f"shift={args.icount_shift},align=off,sleep=off",
            "-drive",f"if=pflash,index=0,format=raw,readonly=on,file={flash}"]
        if args.qemu_data:
            cmd+=["-L",str(args.qemu_data)]
        with err.open("wb") as log:
            p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=log,preexec_fn=no_core)
        state=None
        last=None
        reset_pc=None
        rc=None
        q=None
        terminal="timeout_without_guest_receipt"
        problem=None
        try:
            q=Qmp(p)
            reset_pc=q.pc()
            demand(reset_pc==0xa0000000,"R2D did not begin at the SH-4 reset vector")
            q.do("cont")
            end=monotonic()+args.timeout
            while monotonic()<end:
                q.do("pmemsave",val=PHYS_RECEIPT,size=FILE_LAYOUT.size,filename=str(observation))
                words=FILE_LAYOUT.unpack(observation.read_bytes())
                if words[1]:
                    state=dict(zip(FIELDS,words))
                    q.do("stop")
                    terminal="guest_end_marker"
                    break
                sleep(0.007)
            last=q.pc()
        except PipeClosed:
            try:
                rc=p.wait(timeout=2)
            except subprocess.TimeoutExpired:
                problem="QMP closed while emulator remained alive"
                terminal="unexpected_harness_error"
            else:
                terminal="process_SIGABRT" if rc==-signal.SIGABRT else "process_exit"
        except (RuntimeError, TimeoutError, ValueError) as e:
            problem=str(e)
            terminal="unexpected_harness_error"
        finally:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
        # Retain direct device diagnostics, strip host path-dependent and
        # startup chatter. This describes disposable harnesses only.
        stderr=err.read_text(errors="replace")
        diagnostics=[r.strip() for r in stderr.splitlines() if (
            "WTCSR" in r or "WTCNT" in r or "not supported" in r or "not implemented" in r)]
        events=q.events if q is not None else []
        documented=candidate_checks(cid,state,symbols,events,args.source_clock_hz)
        return dict(case=cid,label=CASES[cid],fixture=fixture,terminal=terminal,
            initial_PC=reset_pc,terminal_PC=last,emulator_exit_code=rc,guest=state,qmp_events_first_8=events,
            qmp_event_counts=dict(q.event_counts) if q else {},
            device_diagnostic=diagnostics,harness_issue=problem,
            documented_controls=documented,pass_documented=all(documented.values()),
            stock_expected_WDT_Missing=(terminal=="process_SIGABRT" and any(
                ("WTCSR" in line or "WTCNT" in line) and "not supported" in line for line in diagnostics)))


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("--qemu",default="qemu-system-sh4")
    p.add_argument("--qemu-data",type=Path)
    p.add_argument("--binutils-prefix",default="sh4-linux-gnu-")
    p.add_argument("--icount-shift",type=int,choices=(4,5,6),default=5)
    p.add_argument("--source-clock-hz",type=int,default=60_000_000,
                   help="board-model assumed divider-2-input clock, not measured Siemens clock")
    p.add_argument("--timeout",type=float,default=4)
    p.add_argument("--expect",choices=("none","stock-missing","basic","all"),default="none")
    p.add_argument("--case",type=int,choices=CASES,action="append")
    a=p.parse_args()
    cases=a.case if a.case else list(CASES)
    seen=[run_case(a,i) for i in cases]
    if a.expect=="stock-missing":
        verdict=all(x["stock_expected_WDT_Missing"] for x in seen)
    elif a.expect=="basic":
        basic=[x for x in seen if x["case"] in IS_TEST_BASIC]
        verdict=bool(basic) and all(x["pass_documented"] for x in basic)
    elif a.expect=="all":
        verdict=all(x["pass_documented"] for x in seen)
    else:
        verdict=None
    executable=shutil.which(a.qemu)
    print(json.dumps(dict(scope="authored SH-4 R2D conformance probes, no OEM, no ISO, no unknown MMIO",
        qemu=subprocess.check_output([a.qemu,"--version"],text=True).splitlines()[0],
        qemu_executable_sha256=digest(Path(executable).read_bytes()) if executable else None,
        binutils=subprocess.check_output([a.binutils_prefix+"as","--version"],text=True).splitlines()[0],
        fixture_source_sha256=digest(FIXTURE.read_bytes()),
        loop_time_control=dict(icount_shift=a.icount_shift,divider2_input_model_hz=a.source_clock_hz),
        expected=a.expect,meets_expectation=verdict,tests=seen,
        documented_tests_passed=sum(x["pass_documented"] for x in seen),
        terminal_kind_counts=dict(Counter(x["terminal"] for x in seen)),
        stock_missing_reproduced=sum(x["stock_expected_WDT_Missing"] for x in seen),
        Windows_CE_boot=False),indent=2,sort_keys=True))
    if verdict is False:
        return 1
    return 0


if __name__=="__main__":
    raise SystemExit(main())
