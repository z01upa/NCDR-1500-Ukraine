#!/usr/bin/env python3
"""Full QEMU R2D A/B: authored TMU0 delivery and register contract.

The monitor starts a private VM and reads guest result RAM via pipes. It never
asserts an IRQ, changes registers, or runs any OEM image. For QTest it uses
the already-authored register protocol probe in OMEGA 019.
"""
import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

BASE = "26a78bd6ee778a40bc06dcc0321feec9a4462370"
RESEARCH = Path("research/omega-native-open-blocker-001")
ASM = Path(__file__).resolve().with_name("tmu_irq_guest.S")
CASES = ("late_unmask", "armed_overflow", "never_started")
FIELDS = (
    "magic", "done", "count", "pre_enable_count", "pre_enable_tcr", "intevt",
    "irq_phase", "irq_tcr", "irq_ack_tcr", "final_tcr", "phase", "final_tstr",
    "pre_enable_tstr", "tcnt_load", "tcnt_before_late_unmask",
)
PACKET = struct.Struct("<" + "I" * len(FIELDS))
FLASH_SIZE = 16 << 20
PHYS_RESULT = 0x0c008000


def need(test, error):
    if not test:
        raise ValueError(error)


def digest(path):
    with path.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def pinned(repo, relative):
    received = (repo / relative).read_bytes()
    expected = subprocess.check_output(
        ["git", "-C", str(repo), "show", f"{BASE}:{relative.as_posix()}"],
        timeout=10,
    )
    need(received == expected, "unexpected changes to frozen prior source " + str(relative))
    return repo / relative


def load_helpers(repo):
    transport = pinned(repo, RESEARCH / "omega_absolute_017/platform/r2d_cf_irq_017.py")
    pinned(repo, RESEARCH / "omega_absolute_017/platform/oem_dependencies_017.py")
    sys.path.insert(0, str(transport.parent))
    try:
        import r2d_cf_irq_017 as monitor
    finally:
        sys.path.pop(0)
    return monitor


def write_fixtures(tool_dir, where, env):
    rows = {}
    for i, name in enumerate(CASES):
        home = where / name
        home.mkdir()
        for tool, args in (
            ("as", ("--isa=sh4", "-little", "--defsym", f"CASE_ID={i}", str(ASM), "-o", "guest.o")),
            ("ld", ("-EL", "-Ttext=0xa0000000", "--entry=_start", "guest.o", "-o", "guest.elf")),
            ("objcopy", ("-O", "binary", "-j", ".text", "guest.elf", "guest.raw")),
        ):
            cli = [str(tool_dir / f"sh4-linux-gnu-{tool}"), *args]
            subprocess.run(cli, cwd=home, env=env, check=True, timeout=15, capture_output=True)
        raw = (home / "guest.raw").read_bytes()
        need(0x600 < len(raw) < 0x1000, "unexpected authored code length")
        flash = home / "guest.flash"
        with flash.open("wb") as out:
            out.write(raw.ljust(FLASH_SIZE, b"\xff"))
        rows[name] = (flash, len(raw), sha256(raw).hexdigest())
    return rows


def run_guest(qemu, data, monitor, work, flash, env):
    work.mkdir()
    result = work / "result.bin"
    cli = [
        str(qemu), "-L", str(data), "-M", "r2d", "-cpu", "sh7751r", "-S",
        "-qmp", "stdio", "-nodefaults", "-display", "none", "-serial", "none",
        "-monitor", "none", "-nic", "none", "-no-reboot", "-icount",
        "shift=5,align=off,sleep=off", "-drive",
        f"if=pflash,index=0,format=raw,readonly=on,file={flash}",
    ]
    with monitor.machine(cli, work, env) as q:
        pc = q.pc()
        q.call("cont")
        for _ in range(250):
            q.call("pmemsave", val=PHYS_RESULT, size=PACKET.size, filename=str(result))
            raw = result.read_bytes()
            need(len(raw) == PACKET.size, "guest readback length")
            row = dict(zip(FIELDS, PACKET.unpack(raw), strict=True))
            if row["done"]:
                break
            time.sleep(.01)
        else:
            raise ValueError("guest did not complete bounded experiment")
        q.call("stop")
    need(row["magic"] == 0x30324d54 and row["done"] == 1, "guest failed/duplicate IRQ " + str(row))
    need(
        (row["final_tstr"], row["pre_enable_tstr"], row["phase"], row["final_tcr"], row["tcnt_load"])
        == (0, 0, 2, 0x21, 59),
        "guest observed malformed timer contract " + str(row),
    )
    return {"reset_pc": f"0x{pc:08x}", "guest": row}


def validate(runs):
    keys = ("count", "pre_enable_count", "pre_enable_tcr", "intevt", "irq_phase", "irq_tcr", "irq_ack_tcr")
    expected = {
        "stock": {
            "late_unmask": (0, 0, 0x001, 0, 0, 0, 0),
            "armed_overflow": (1, 1, 0x021, 0x400, 1, 0x121, 0x021),
            "never_started": (0, 0, 0x001, 0, 0, 0, 0),
        },
        "patched": {
            "late_unmask": (1, 0, 0x101, 0x400, 2, 0x121, 0x021),
            "armed_overflow": (1, 1, 0x021, 0x400, 1, 0x121, 0x021),
            "never_started": (0, 0, 0x001, 0, 0, 0, 0),
        },
    }
    for build, cases in expected.items():
        for name, want in cases.items():
            row = runs[build]["cases"][name]["guest"]
            got = tuple(row[key] for key in keys)
            need(got == want, f"{build} {name}: expected {want}; observed {got} ({row})")
    for case in CASES:
        need(runs["stock"]["cases"][case]["reset_pc"] == runs["patched"]["cases"][case]["reset_pc"],
             "A/B initial PC differs")
    return {
        "late_unmask_irq_counts_stock_patched": [
            runs[x]["cases"]["late_unmask"]["guest"]["count"] for x in ("stock", "patched")
        ],
        "patched_late_irq_intevt": "0x400",
        "positive_control_counts": [
            runs[x]["cases"]["armed_overflow"]["guest"]["count"] for x in ("stock", "patched")
        ],
        "never_started_counts": [
            runs[x]["cases"]["never_started"]["guest"]["count"] for x in ("stock", "patched")
        ],
        "timer_stopped_before_late_unmask": True,
        "guest_ack_cleared_underflow": True,
        "duplicate_after_ack_in_bounded_guest_run": False,
    }


def qtest_ab(repo, pairs, data, env):
    latch = pinned(repo, RESEARCH / "omega_absolute_019/platform/tmu_latch_019.py")
    clock = pinned(repo, RESEARCH / "omega_absolute_018/platform/tmu_clock_018.py")
    outcomes = {}
    for name, binary in pairs:
        argv = [sys.executable, "-B", str(latch), str(binary), "--data-dir", str(data),
                "--host-transport", str(clock)]
        if name == "patched":
            argv.append("--require-contract")
        raw = subprocess.check_output(argv, env=env, timeout=35)
        result = json.loads(raw)
        need(result["latch_match"] is (name == "patched"), "unexpected QTest latch outcome " + name)
        need(result["irq_pin_measured"] is False, "register-only QTest must not claim IRQ delivery")
        if name == "stock":
            need(result["observed"] == result["old_source_prediction"], "stock QTest prediction did not reproduce")
        outcomes[name] = result
    return outcomes


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for n in ("repo", "tools", "data", "stock", "patched"):
        p.add_argument("--" + n, required=True, type=lambda x: Path(x).resolve(strict=True))
    p.add_argument("--qtest", action="store_true", help="also run the pinned 019 register-only probe")
    a = p.parse_args()
    repo_head = subprocess.check_output(["git","-C",str(a.repo),"rev-parse","HEAD"], text=True, timeout=10).strip()
    need(repo_head == BASE, "expected OMEGA 019 commit " + BASE)
    monitor = load_helpers(a.repo)
    env = dict(os.environ, LC_ALL="C", PYTHONDONTWRITEBYTECODE="1")
    pairs = (("stock", a.stock), ("patched", a.patched))
    report = {"scope": "AUTHORED_R2D_TMU0_FUNCTIONAL_ONLY_NOT_WINDOWS_CE", "base": BASE,
              "guest_source_sha256": digest(ASM), "runner_source_sha256": digest(Path(__file__)),
              "host_irq_injection": False, "oem_image_used": False, "runs": {}}
    with TemporaryDirectory(prefix="omega020-tmu0-irq-") as tmp:
        where = Path(tmp)
        fixtures = write_fixtures(a.tools, where, env)
        report["fixtures"] = {name: {"bytes": n, "sha256": h} for name, (_, n, h) in fixtures.items()}
        for name, qemu in pairs:
            version = subprocess.check_output([str(qemu), "--version"], text=True, env=env, timeout=10).splitlines()[0]
            need("11.1.4" in version, "unexpected QEMU version " + version)
            cases = {case: run_guest(qemu, a.data, monitor, where / f"{name}-{case}", flash, env)
                     for case, (flash, _, _) in fixtures.items()}
            report["runs"][name] = {"version": version, "binary_sha256": digest(qemu), "cases": cases}
    need(report["runs"]["stock"]["binary_sha256"] != report["runs"]["patched"]["binary_sha256"],
         "stock and patched inputs must differ")
    report["conclusions"] = validate(report["runs"])
    if a.qtest:
        report["register_qtest"] = qtest_ab(a.repo, pairs, a.data, env)
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
