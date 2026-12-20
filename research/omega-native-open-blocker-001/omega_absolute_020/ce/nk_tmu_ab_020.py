#!/usr/bin/env python3
"""Read-only comparison of the pinned NK component prefix, never OEM cold boot.

The only entry selection is the documented OMEGA 010 test entry. No PC change
after entry, guest writes by the probe, injected MMIO answers, network/chardev
listener, BIOS, optical disc, patches to NK, or finished OS is involved.
"""
import argparse
from collections import Counter
from contextlib import contextmanager
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
import select
import shutil
import subprocess
import sys
from tempfile import mkdtemp

BASE = "26a78bd6ee778a40bc06dcc0321feec9a4462370"
ROM_INPUT = "d5a626f03cd1ef945d699b17332d57acf8f7c6fd7bbe765fbbcc771e14d90847"
HIST = "research/omega-native-open-blocker-001/omega_absolute_010/system-core"
HELPERS = {
    "qemu_core_010.py": "7d5c9158ab1bcbd7e5e414b294e476fae4d40633d079f9a67c26b4f1e6a0e367",
    "system_core_010.py": "d887597900e50a32f886af32e54a98ab6e1e1c1b3bba52873b59eaa4e605dd65",
}
EVENT_RE = re.compile(r"\b(sh_timer_(?:start_stop|read|write))\b")
EVENTS = ("sh_timer_start_stop", "sh_timer_read", "sh_timer_write")


def digest(path):
    with path.open("rb") as handle:
        return file_digest(handle, "sha256").hexdigest()


def check(value, wanted, label):
    if value != wanted:
        raise ValueError(f"{label}: {value!r} != {wanted!r}")


def read_text(path):
    return path.read_text(encoding="utf-8", errors="replace")


def events(path):
    counts = Counter(EVENT_RE.findall(read_text(path)))
    return {key: counts[key] for key in EVENTS}


def launch_base(qemu, data, log):
    return [str(qemu), "-L", str(data), "-M", "r2d", "-cpu", "sh7751r",
            "-S", "-nodefaults", "-display", "none", "-serial", "none",
            "-monitor", "none", "-nic", "none", "-no-reboot",
            "-trace", "enable=sh_timer_*", "-D", str(log)]


@contextmanager
def qemu_process(cmd, stderr_path):
    with stderr_path.open("wb") as stderr:
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=stderr)
        try:
            yield p
        finally:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=2)
            p.stdin.close()
            p.stdout.close()


def qtest_line(p, cmd, expected):
    p.stdin.write(cmd + b"\n")
    p.stdin.flush()
    if not select.select([p.stdout], [], [], 3)[0]:
        raise TimeoutError("qtest did not answer")
    check(p.stdout.readline().rstrip(), expected, "qtest result")


def logging_control(qemu, data, tmp):
    log = tmp / "qtest.trace"
    with qemu_process(launch_base(qemu, data, log) + ["-qtest", "stdio"],
                      tmp / "qtest.stderr") as p:
        # Separate empty machine; confirm logger sees actual read and write.
        qtest_line(p, b"writew 0x1fd80010 0", b"OK")
        qtest_line(p, b"readw 0x1fd80010", b"OK 0x0000000000000000")
    expected = {"sh_timer_start_stop": 0, "sh_timer_read": 1, "sh_timer_write": 1}
    check(events(log), expected, "trace positive control")
    return {"control_is_guest": False, "TCR0_reset_read": "0x0000",
            "one_read_one_write_visible": True, "events": expected}


def original_prefix(qemu, data, image, tmp, core, rom):
    needle = tmp / "prefix.trace"
    stderr = tmp / "prefix.stderr"
    cmd = launch_base(qemu, data, needle) + ["-gdb", "stdio", "-device",
        f"loader,file={image},addr=0xc1f0000,force-raw=on", "-d", "unimp,guest_errors"]
    with qemu_process(cmd, stderr) as p:
        debug = core.Debug(p)
        debug.req("qSupported:hwbreak+")
        check(debug.req("?").startswith("T05"), True, "halted R2D startup")
        reset = core.hx(debug.regs()["pc"])
        at_reset = events(needle)
        # In this OMEGA 010 mode only, after selecting the entry the original
        # code advances naturally to *before* PTEA or any OEM board guard.
        result = core.prepare(debug, rom, omit="none_enter_only")
        history = debug.entries
    observed = events(needle)
    trace = read_text(needle)
    err = read_text(stderr)
    unrelated_log_lines = [x for x in (trace + "\n" + err).splitlines()
                          if x.strip() and not EVENT_RE.search(x)
                          and "terminating on signal" not in x]
    if unrelated_log_lines:
        raise ValueError("unexpected raw diagnostic; inspect private run, no success receipt")
    return {"reset_pc": reset, "entry_selections": history, **result,
            "TMU_events_at_reset": at_reset, "TMU_events_entire_prefix": observed,
            "TMU_MMIO_reached": bool(observed["sh_timer_read"] + observed["sh_timer_write"]),
            "unexpected_diagnostic_lines": len(unrelated_log_lines),
            "physical_acceptance": False, "authentic_cold_boot": False,
            "OEM_continuation_tested": False, "W32A": False}


def run(args):
    tree = subprocess.check_output(["git", "-C", str(args.repo), "rev-parse", "HEAD"],
                                   text=True).strip()
    check(tree, BASE, "baseline")
    check(digest(args.repo / "NK.BIN"), ROM_INPUT, "unmodified original NK")
    for helper, expected in HELPERS.items():
        check(digest(args.repo / HIST / helper), expected, helper)
    sys.path.insert(0, str(args.repo / HIST))
    sys.dont_write_bytecode = True
    import qemu_core_010 as core
    from system_core_010 import MAP, PINS, ROM
    import runpy
    for p, h in PINS.items():
        check(digest(args.repo / p), h, p)
    check(digest(args.decoded / "address_map.json"), MAP, "decoded map")
    image = args.decoded / "addressed_image.bin"
    check(digest(image), ROM, "decoded NK bytes")
    image_class = runpy.run_path(str(args.repo / next(iter(PINS))))["Image"]
    rom = image_class(args.decoded)
    check(sha256(rom.b).hexdigest(), ROM, "re-read decoded NK bytes")
    facts = {"baseline": BASE, "NK_original_sha256": ROM_INPUT, "NK_mapped_sha256": ROM,
             "NK_map_sha256": MAP, "false_claims": ["native cold boot", "native FILESYS",
             "live W32A", "neutrality after the unexecuted OEM boundary", "physical acceptance"]}
    for name, qemu in (("stock", args.stock), ("patched", args.patched)):
        tmp = Path(mkdtemp(prefix=f"{name}-", dir=args.private_dir))
        try:
            facts[name] = {
                "binary_version": subprocess.check_output([str(qemu), "--version"], text=True).splitlines()[0],
                "binary_sha256": digest(qemu),
                "logger_positive_control": logging_control(qemu, args.data, tmp),
                "guest_prefix": original_prefix(qemu, args.data, image, tmp, core, rom),
            }
        except Exception:
            print(f"{name} failed; private logs retained at {tmp}", file=sys.stderr)
            raise
        else:
            shutil.rmtree(tmp)
    check(facts["stock"]["binary_sha256"] == facts["patched"]["binary_sha256"], False,
          "two distinct builds")
    facts["guest_prefix_observations_equal"] = facts["stock"]["guest_prefix"] == facts["patched"]["guest_prefix"]
    facts["TMU_fix_changes_demonstrated_boot_depth"] = (
        "no difference up to measured boundary" if facts["guest_prefix_observations_equal"]
        else "different observations; require diagnosis before promotion"
    )
    print(json.dumps(facts, ensure_ascii=False, indent=2, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ["repo", "decoded", "stock", "patched", "data", "private-dir"]:
        parser.add_argument(f"--{arg}", type=lambda p: Path(p).resolve(), required=True)
    run(parser.parse_args())
