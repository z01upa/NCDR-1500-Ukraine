#!/usr/bin/env python3
"""Pinned REPLAY of a documented ordinary R2D CompactFlash IDE interrupt only."""
import argparse
from contextlib import contextmanager
from hashlib import sha256, file_digest
import json
import os
from pathlib import Path
import re
import select
import struct
import subprocess
from tempfile import TemporaryDirectory
import time

import oem_dependencies_017 as oem

HERE = Path(__file__).resolve().parent
PINS = {
    "10.0.13": "ed81093a5dd25410ee2afbeb39dd6ace2699752316879383835c2b5eb2afeecd",
    "11.1.4": "2b803ed06db66d7525a935561c2e894a1d99e4c014b563b71e0cf5bedd41487a",
    "as": "f04bd9ca808704c0a4a53294430ae80457276d57502aa8c55d010971b406543e",
    "ld": "85db582f731e236d6668ed6e03c7830e05612e6ab30208b907b686ec2a8c6ac1",
    "objcopy": "193a64550eaf1488ef19a02c9c1c4899f6c699b4caa7d84ed540c72d82f67f08",
}
CPU = ("sh7750r", "sh7751r", "sh7785")
MODELS = ("none", "r2d")
FLASH = 16 << 20
OPTION = 0x800
RECEIPT = 0x0c008000
FIXTURE = HERE / "r2d_cf_irq_017.S"
WORDS = struct.Struct("<22I")
FIELDS = (
    "magic", "completed", "case", "mask_initial", "status_initial", "signature",
    "interrupts_before_second_phase", "interrupts_total", "status_payload_initial",
    "commands_sent", "identify_words", "handler_primary_status_reads", "mask_final",
    "status_after_transfer", "mask_after_first_phase", "device_nien_write",
    "status_payload_final", "event_first", "alt_status_first", "event_second",
    "alt_status_second", "primary_status_ack",
)
# Case name, authored one-byte intervention, optical hardware present, first/total IRQ
CASES = (
    ("correct_fpga_and_device_enable", 0, True, 1, 1),
    ("wrong_fpga_card_detect_mask", 1, True, 0, 0),
    ("unmask_already_pending_command", 2, True, 0, 1),
    ("actual_device_nien_asserted", 3, True, 0, 0),
    ("alternate_status_then_primary_ack", 4, True, 2, 2),
    ("no_atapi_device", 0, False, 0, 0),
)
need = oem.require

# Both board contracts are distinct. Addresses from the OEM are checked
# against the mapping only; no I/O goes to unknown OEM ports.
PROBES = {
    "r2d_flash_at_phys_0": (0x00000000, 2, "r2d.flash"),
    "r2d_fpga_irq_mask": (0x04000000, 2, "r2d-fpga"),
    "r2d_ide_control": (0x1400080c, 2, "ide-mmio.2"),
    "r2d_ide_taskfile": (0x14001000, 16, "ide-mmio.1"),
    "r2d_ordinary_result_ram": (RECEIPT, 0x300, None),
    "oem_early_read_area4": (0x12000000, 1, None),
    "oem_early_read_area6": (0x19800000, 1, None),
    "oem_early_serial_like": (0x11000001, 1, None),
    "oem_atapi_task_aperture": (0x14000000, 2, None),
    "oem_atapi_control_aperture": (0x16000000, 2, None),
    "oem_atapi_mask_aperture": (0x12800000, 1, None),
}


def bytes_sha(raw):
    return sha256(raw).hexdigest()


def path_sha(path):
    with path.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def check_exec(path, pin):
    need(path_sha(path) == PINS[pin], "changed executable "+pin)
    return path


class QMP:
    def __init__(self, p):
        self.p, self.buf, self.i = p, bytearray(), 0
        need("QMP" in self.read(), "no QMP greeting")
        self.call("qmp_capabilities")

    def read(self):
        end = time.monotonic() + 8
        while b"\n" not in self.buf:
            delay = max(0, end-time.monotonic())
            need(select.select([self.p.stdout], [], [], delay)[0], "QMP timed out")
            data = os.read(self.p.stdout.fileno(), 32768)
            need(bool(data), "unexpected QMP EOF")
            self.buf.extend(data)
            need(len(self.buf) < 1 << 20, "QMP output bounds exceeded")
        line, self.buf = self.buf.split(b"\n", 1)
        return json.loads(line)

    def call(self, name, **args):
        self.i += 1
        req = json.dumps({"execute": name, "arguments": args, "id": self.i}).encode()+b"\n"
        self.p.stdin.write(req)
        self.p.stdin.flush()
        while True:
            msg = self.read()
            if "event" in msg:
                continue
            need(type(msg) is dict and msg.get("id") == self.i and "return" in msg, "QMP command failed: "+name)
            return msg["return"]

    def hmp(self, cmd):
        return self.call("human-monitor-command", **{"command-line": cmd})

    def pc(self):
        m = re.search(r"\bPC\s*=\s*(?:0x)?([0-9a-f]+)", self.hmp("info registers"), re.I)
        need(m is not None, "no reset PC in QEMU observation")
        return int(m[1], 16)


@contextmanager
def machine(command, where, env):
    # QMP talks through process pipes, not a network listener. Only this
    # test's temp folder is passed to pmemsave.
    with (where/"errors").open("wb") as err:
        p = subprocess.Popen(command, cwd=where, env=env, stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=err)
        try:
            yield QMP(p)
        except Exception as exc:
            details = (where/"errors").read_text(errors="replace")[-900:]
            raise RuntimeError(str(exc)+": "+details) from exc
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


def flatview(s):
    s = s.replace("\r\n", "\n")
    rows = [p for p in re.split(r"(?m)^FlatView #", s)
            if '\n AS "memory", root: system' in p]
    need(len(rows) == 1, "ambiguous system physical FlatView")
    ranges = [(int(a,16),int(b,16),n.strip()) for a,b,n in
              re.findall(r"(?m)^  ([0-9a-f]+)-([0-9a-f]+) \([^\n]+\): ([^\n\r]+)$", rows[0])]
    need(ranges or "No rendered FlatView" in rows[0], "missing physical ranges")
    need(all(a <= b for a,b,_ in ranges)
         and all(x[1] < y[0] for x,y in zip(sorted(ranges), sorted(ranges)[1:])),
         "ambiguous physical map")
    return {label: {"address": hex(addr), "bytes": width,
                    "region": next((n for lo,hi,n in ranges if lo <= addr and addr+width-1 <= hi), None)}
            for label,(addr,width,_) in PROBES.items()}


def board_contract(mapping, expected):
    if expected == "none":
        need(all(v["region"] is None for v in mapping.values()), "empty-machine comparison is not empty")
    else:
        need(all(mapping[k]["region"] == native for k,(_,_,native) in PROBES.items() if native)
             and mapping["r2d_ordinary_result_ram"]["region"] == "r2d.sdram",
             "documented R2D windows/RAM do not match actually rendered map")
        need(all(v["region"] is None for k,v in mapping.items() if k.startswith("oem_")),
             "at least one distinct OEM range unexpectedly mapped")


def build(root, work, env):
    tools = {}
    for t in ("as","ld","objcopy"):
        tools[t] = check_exec(root/"usr"/"bin"/("sh4-linux-gnu-"+t), t)
    for argv in (
        (tools["as"], "-little", "--isa=sh4", FIXTURE, "-o", "fixture.o"),
        (tools["ld"], "-EL", "-Ttext=0xa0000000", "--entry=_start", "fixture.o", "-o", "fixture.elf"),
        (tools["objcopy"], "-O", "binary", "-j", ".text", "fixture.elf", "fixture.code"),
    ):
        subprocess.run(argv, cwd=work, env=env, check=True, capture_output=True, timeout=20)
    code = (work/"fixture.code").read_bytes()
    need(OPTION < len(code) < FLASH and code[OPTION] == 0, "unexpected authored control-byte offset")
    return code


def baseopts(qemu, root, model):
    return [
        str(qemu), "-L", str(root/"usr"/"share"/"qemu"), "-M", model,
        "-nodefaults", "-nic", "none", "-display", "none", "-monitor", "none",
        "-serial", "none", "-S", "-qmp", "stdio",
    ]


def trace(qemu, root, cpu, case, has_ide, raw, where, env):
    authored = raw[:OPTION] + bytes((case,)) + raw[OPTION+1:]
    (where/"authored.pflash").write_bytes(authored.ljust(FLASH, b"\xff"))
    command = baseopts(qemu, root, "r2d") + [
        "-cpu", cpu, "-no-reboot", "-icount", "shift=5,align=off,sleep=off",
        "-drive", "if=pflash,index=0,format=raw,readonly=on,file=authored.pflash",
    ]
    if has_ide:
        command += ["-drive", "if=ide,index=0,media=cdrom"]
    with machine(command, where, env) as q:
        initial_pc = q.pc()
        qom = q.hmp("info qom-tree")
        need(f"({cpu}-superh-cpu)" in qom, "configured CPU is not the realized CPU")
        m = flatview(q.hmp("info mtree -f"))
        board_contract(m, "r2d")
        q.call("cont")
        state = where/"observation"
        for _ in range(80):
            q.call("pmemsave", val=RECEIPT, size=0x300, filename=state.name)
            buffer = state.read_bytes()
            need(len(buffer)==0x300, "partial observation buffer")
            fields = dict(zip(FIELDS, WORDS.unpack_from(buffer), strict=True))
            if fields["completed"]:
                break
            time.sleep(.01)
        else:
            raise ValueError("test never returned to its observation point")
        q.call("stop")
    return initial_pc, m, fields, buffer[0x100:], bytes_sha(authored)


def check_trial(record, payload, entry):
    name, case, has_ide, before, after = entry
    r = record
    need((r["magic"],r["case"]) == (0x71494643,case), "unknown authored observation: "+name)
    start_mask = 0x100 if case in (1,2) else 0x200
    need(r["mask_initial"] == start_mask, "wrong FPGA mask read-back: "+name)
    if not has_ide:
        need(r["completed"] == 2 and r["signature"] == 0
             and r["status_initial"] == 0 and not any(payload)
             and all(r[k]==0 for k in FIELDS[6:]), "no-device negative was not empty")
        return {"irq_events": [], "drive_present": False, "identify_bytes": 0}
    need(r["completed"] == 1 and r["signature"] == 0xeb14 and r["identify_words"] == 256
         and r["commands_sent"] == 1 and len(payload) == 512
         and r["status_initial"] == r["status_after_transfer"] == 0x50
         and r["status_payload_initial"] == r["status_payload_final"] == 0x58,
         "actual packet IDENTIFY data absent or malformed: "+name)
    word0, = struct.unpack_from("<H",payload)
    # Word 0: bit 15 is the ATAPI device, bits 12:8 type 5 (CD-ROM),
    # bits 1:0 encode packet size. QEMU IDENTIFY data is not a disc.
    need((word0 & 0x9f03) == 0x8500, "unexpected device capability type: "+name)
    need(r["mask_after_first_phase"] == start_mask
         and r["mask_final"] == (0x200 if case==2 else start_mask)
         and r["device_nien_write"] == (2 if case==3 else 0)
         and (r["interrupts_before_second_phase"],r["interrupts_total"]) == (before, after),
         "FPGA/device interrupt causality not witnessed: "+name)
    events = []
    for i,k in enumerate(("first","second"), 1):
        value = (r["event_"+k],r["alt_status_"+k])
        need(value == ((0x220,0x58) if i <= after else (0,0)),
             "unexpected event or payload acknowledgement: "+name)
        if i <= after:
            events.append(hex(value[0]))
    need(r["primary_status_ack"] == (0x58 if after else 0)
         and r["handler_primary_status_reads"] == (1 if after else 0),
         "normal read did not acknowledge at expected count: "+name)
    return {"irq_events": events, "drive_present": True, "identify_bytes": len(payload),
            "identify_word0": hex(word0), "identify_payload_sha256": bytes_sha(payload),
            "events_before_late_unmask": before}


def run(repo, toolchain, comparison):
    static = oem.graph(repo)
    env = dict(os.environ, LC_ALL="C")
    env["LD_LIBRARY_PATH"] = ":".join(str(toolchain/d) for d in (
        "usr/lib/x86_64-linux-gnu","lib/x86_64-linux-gnu"))
    by_version, canonical, canonical_map = {}, None, None
    with TemporaryDirectory(prefix="o17-authored-r2d-") as raw_work:
        work = Path(raw_work)
        code = build(toolchain, work, env)
        fixture_sha = bytes_sha(code)
        cpu_runs = 0
        for v, root in (("10.0.13",toolchain),("11.1.4",comparison)):
            q = check_exec(root/"usr"/"bin"/"qemu-system-sh4", v)
            def ask(*args):
                return subprocess.check_output([q,*args], env=env, text=True, timeout=15)

            version = ask("--version").splitlines()[0]
            need(version.startswith("QEMU emulator version "+v+" "), "wrong binary version")
            machines = tuple(sorted(line.split()[0] for line in ask("-machine","help").splitlines()[1:]
                                    if line.strip()))
            cpus = tuple(sorted(line.strip() for line in ask("-cpu","help").splitlines()[1:]
                               if line.strip()))
            need(machines == MODELS and cpus == CPU, "unexpected official supported models")
            where = work/(v+"-empty")
            where.mkdir()
            with machine(baseopts(q,root,"none"),where,env) as empty:
                no_board = flatview(empty.hmp("info mtree -f"))
                board_contract(no_board, "none")
            reset_expected = 0xa0000000 if v=="10.0.13" else 0x0
            by_cpu = {}
            for c in CPU:
                cases, hashes = {}, set()
                for entry in CASES:
                    name, case, has_ide, _, _ = entry
                    where = work/("-".join((v,c,name)))
                    where.mkdir()
                    reset,m,raw,payload,probe_sha = trace(q,root,c,case,has_ide,code,where,env)
                    cpu_runs += 1
                    need(reset == reset_expected, "different actual reset address in pinned version/cpu")
                    result = check_trial(raw,payload,entry)
                    if has_ide:
                        hashes.add(result["identify_payload_sha256"])
                    result.update(observed_words=raw, authored_code_sha256=probe_sha)
                    cases[name] = result
                    if canonical_map is None:
                        canonical_map = m
                    need(m == canonical_map, "CF mapping changed with CPU, version, or device")
                need(len(hashes) == 1, "device payload changed when only interrupt control differed")
                if canonical is None:
                    canonical = cases
                need(cases == canonical, "documented comparison differed across pinned CPU models or versions")
                by_cpu[c] = {"reset_pc": hex(reset_expected),
                             "cases_equal_to_common_observations": True,
                             "case_count": len(cases)}
            by_version[v] = {"version_string":version, "binary_sha256":PINS[v], "supported_cpu_models":list(cpus),
                             "supported_machines":list(machines), "none_has_supported_windows":False,
                             "r2d_models":by_cpu}
    assert canonical and canonical_map
    o = static["oem_optical_software_expectations"]
    derived = canonical["correct_fpga_and_device_enable"]["irq_events"][0]
    need(derived != o["atapi_software_event_key"] and derived == o["display_software_event_key"],
         "expected measured R2D versus historically static OEM difference")
    want = (("taskfile_physical","oem_atapi_task_aperture"),
            ("control_physical","oem_atapi_control_aperture"),
            ("mask_register_physical","oem_atapi_mask_aperture"))
    need(all(o[k]==canonical_map[m]["address"] and canonical_map[m]["region"] is None for k,m in want),
         "expected OEM MMIO coordinates vs actual R2D apertures")
    return {
        "schema":"OMEGA017.r2d-board-contract.v1",
        "exact_base":oem.BASE, "status":oem.RELEASE,
        "fixture":{"source_sha256":path_sha(FIXTURE), "authored_flash_code_sha256":fixture_sha,
                   "code_bytes":len(code), "single_varying_flash_byte_at":hex(OPTION),
                   "directly_started_cpu_bare_metal":True,"software":"initiates only standard IDENTIFY PACKET, no media",
                   "source_dependency_sha256":path_sha(HERE/"oem_dependencies_017.py"),
                   "runner_source_sha256":path_sha(Path(__file__).resolve())},
        "qemu_versions":by_version, "r2d_vm_runs":cpu_runs, "empty_machine_queries":len(by_version),
        "common_observations":canonical, "r2d_physical_map":canonical_map,
        "hypothesis": {"switching_CPU_model_or_QEMU_version_replaces_R2D_with_Siemens_platform":"refuted for tested configurations",
                       "Linux_or_POLLED_IDE_proof_entails_OEM_IRQ_delivery":"unsupported",
                       "observed_board_non_equivalence_suffices_to_explain_isolated_010_exception":"not tested; remains unresolved"},
        "optical_difference":{"observed_r2d_event":derived, **o,
                              "static_oem_event_key_is_not_measured_physical_delivery":True,
                              "different_apertures_and_event_key":True},
        "oem_dependency_graph":static,
        "cold_oem_windows_ce":False, "live_w32a":False, "live_data_manager":False,
        "new_gate_credits":[],
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for flag in ("repo","toolchain-root","comparison-root"):
        p.add_argument("--"+flag, required=True, type=lambda v: Path(v).resolve())
    a = p.parse_args()
    try:
        print(json.dumps(run(a.repo,a.toolchain_root,a.comparison_root),sort_keys=True,indent=2))
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        p.exit(2, "OMEGA 017 OEM-platform audit failed: "+str(exc)+"\n")


if __name__ == "__main__":
    main()
