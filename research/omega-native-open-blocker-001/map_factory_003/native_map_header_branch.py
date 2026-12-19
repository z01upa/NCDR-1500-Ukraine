"""MF003 read-only native acceptance witnesses for the exact MF002 MP0.

Runs only bounded ABI slices of already pinned, unmodified NavigationRem and
COREDLL. An authentic caller buffer is not an observed media read. Never boots a
ROM, synthesizes a service, creates a disk, or runs an altered map header.
"""
from argparse import ArgumentParser
from hashlib import sha256, file_digest
from pathlib import Path
from struct import unpack_from
import json
import sys
from zipfile import ZipFile

BASE = "b24d1acd7240f3dbebb9877ef315a343fb6bf12f"
MF002 = "2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f"
H26 = "824ec2a50abba48c3657e8c894bba4d16c3dcb765140dad8b2298c7e0130b642"
H26_ARCHIVE = "a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36"
H26_MEMBER = "disabled/DUAL.NON_DRIVABLE.mp0lab"
COLD_RECEIPT = "e94a1f3e7507383f62a4bf08f9bdcd31c2b643d380d8859b65a8a831068b2d0d"
BNL_HEADER = "1e7d9036715acff77795ba0c8ce00de1301b10d4c74d819a0785e31f67f4d0c3"
VM_VERSION = "3.3.3"
VERSION_BUFFER = 0x17100000
SLOTS = (0, 16, 32, 48, 64)
TAIL_LIMIT = 0x101267C
PHASES = (0xFFB6CC, 0xFFB6FA)
MARKERS = {
    0xFFB6B4: "comparator_dispatch",
    0x101796C: "comparator_entry",
    0x1017934: "validate_two_dots",
    0x1017948: "missing_first_dot_delay_slot",
    0x1017946: "missing_first_dot_branch",
    0xFFB6B8: "comparator_return",
    0xFFB6BE: "reject_negative_status",
    0xFFB6C8: "reject_zero_comparison",
}


def need(condition, label):
    if not condition:
        raise ValueError(label)


def sha(data):
    return sha256(data).hexdigest()


def file_sha(path):
    with path.open("rb") as src:
        return file_digest(src, "sha256").hexdigest()


def known_prefix(path, wanted, n):
    need(file_sha(path) == wanted, "wrong MP0 input")
    with path.open("rb") as src:
        return src.read(n)


def pin_api_sources(repo):
    stages = repo / "research/omega-native-open-blocker-001"
    folder = stages / "genesis_001"
    need(file_sha(folder / "REGISTRATION-CUT.json") == COLD_RECEIPT, "unexpected prior receipt")
    for filename, expected in {
        "registration_cut.py": "fa56f409ba828a056b63308bc2afcf41b887421cf315735be8a51d13a99c8525",
        "native_header_projection.py": "6c9df85cf273860e882eecfb2056e13dec188a1831ab47072ef9ecb1b0a0ab18",
        "regional_metadata.py": "bffd77213d97052f93916b3068ed1617daa407cd672fa3f15fa2fd570d13a954",
    }.items():
        need(file_sha(folder / filename) == expected, "prior helper pin mismatch: " + filename)
    sys.path.insert(0, str(folder))
    return stages


def native_cases(rom, stages, headers):
    import pypcode
    need(pypcode.__version__ == VM_VERSION, "unexpected PyPcode version")
    from registration_cut import SECTIONS, NAV, VM_SHA, pin
    from native_header_projection import ALLOWED
    path = stages / "one_road/s4_field_291.py"
    pin(path, VM_SHA)
    sys.path.insert(0, str(path.parent))
    from s4_field_291 import VM, OUT, STACK
    parts = {}
    for name, idx, addr, extent, digest in SECTIONS:
        section = pin(rom / name / f"section_{idx}.bin", digest)
        need(extent is None or len(section) <= extent, "O32 extent mismatch")
        parts[addr] = section if extent is None else section.ljust(extent, b"\0")
    code = parts.pop(NAV)
    # No routine can proceed into a guessed kernel page or provider result.
    need(not any(lo <= 0x5808 < lo + len(blob) for lo, blob in parts.items()), "kernel data mapped")

    class ReachedBoundary(Exception):
        pass

    class Stock(VM):
        def __init__(self, phases=()):
            super().__init__(code)
            self.base = NAV
            self.phases = phases
            self.min_trace = []
            self.reached = None

        def read(self, addr, size):
            if size == 2 and addr == self.pc:
                if addr in self.phases:
                    self.reached = addr
                    raise ReachedBoundary
                if addr in MARKERS:
                    self.min_trace.append({"pc": hex(addr), "stage": MARKERS[addr]})
            for lo, blob in parts.items():
                if lo <= addr <= lo + len(blob) - size:
                    return bytes(self.mem.get(addr + i, blob[addr - lo + i]) for i in range(size))
            return super().read(addr, size)

    def validate(header):
        need(len(header) == 94 and all(0 in header[i:] for i in SLOTS), "unbounded header argument")
        values = [header[i:].split(b"\0", 1)[0][:15] + b"\0" for i in SLOTS]
        # The 8-byte tail is compared to an independent LE host projection.
        # The real routine produces aligned +80/u32, +84/u16, +88/u32, +92/u32.
        n80, n84, n86, n90 = unpack_from("<IHII", header, 80)
        payload = b"".join(v.ljust(16, b"\xA5") for v in values)
        v = Stock()

        def header_arg(m):
            m.put(STACK + 0x14, header)
            m.put(OUT, b"\xA5" * 96)

        decoded, _ = v.run(header, entry=0x10125B4, stop_at=TAIL_LIMIT,
            allowed=(0x10125B4, TAIL_LIMIT - 2), allowed_extra=ALLOWED, setup=header_arg,
            abi={"r8": OUT}, budget=3000, output_size=96)
        need(decoded[:80] == payload, "text projection differs")
        need(unpack_from("<IH2xII", decoded, 80) == (n80, n84, n86, n90), "numeric projection differs")
        need(decoded[86:88] == b"\xA5\xA5", "unexpected padding write")
        header_steps = v.steps

        # 10162FC moves the string from the header object to the caller
        # version argument, then 1016306 would run real thread-context cleanup.
        # Observe before cleanup. The caller scratch and ABI are local inputs;
        # no status of a skipped call is read or filled in.
        v = Stock()

        def projection_arg(m):
            m.put(STACK + 0x10, decoded)
            m.put(VERSION_BUFFER, b"\xA5" * 24)

        v.run(b"", entry=0x10162FC, stop_at=0x1016306, allowed=(0x10162FC,0x1016304),
            allowed_extra=((0xFF8898,0xFF889E),(0x1FA1000,0x1FE0FFF)),
            abi={"r9": VERSION_BUFFER}, setup=projection_arg, budget=1000, output_size=0)
        copied = v.read(VERSION_BUFFER, 16)
        need(copied == values[-1].ljust(16, b"\xA5"), "version getter differs from +64")
        getter_steps = v.steps

        # FFB6A0 contains the native family initializer followed by the native
        # comparison and real caller branching. Stop at the *reached* boundary,
        # with no branch forced and no fabricated success status.
        v = Stock(phases=PHASES)

        def version_arg(m):
            m.put(STACK + 0x24, copied)
            # Initial output slot is cleared in the FFB69E delay slot.
            m.put(STACK + 0x10, bytes(4))

        try:
            v.run(b"", entry=0xFFB6A0, allowed=(0xFFB6A0,0xFFB6FA),
                allowed_extra=((0x1017934,0x1017A0E), (0x1FA1000,0x1FE0FFF), (0xFF88A4,0xFF88AA)),
                setup=version_arg, budget=2200, output_size=0)
        except ReachedBoundary:
            pass
        else:
            raise ValueError("no branch boundary")
        raw_status = v.regs()["r0"]
        status = raw_status if raw_status < 1 << 31 else raw_status - (1 << 32)
        compare = int.from_bytes(v.read(STACK + 0x10, 4), "little")
        family = v.read(STACK + 0x1C, 5)
        need(family == b"4.4.\0", "native family differs")
        need(compare in (0,1) and (v.reached == 0xFFB6CC) == (status == 0 and compare == 1),
             "unexpected acceptance branch relationship")
        return {
            "physical_prefix_bytes_checked": len(header),
            "prefix_sha256": sha(header),
            "metadata": {f"plus{i}": values[SLOTS.index(i)][:-1].decode("ascii") for i in (32,48,64)},
            "native_header_projection": {"range": ["0x10125b4","0x101267c"], "instructions_until_cut": header_steps,
                "numeric_output_80_84_88_92": [n80,n84,n86,n90]},
            "native_version_getter": {"range": ["0x10162fc","0x1016306"], "instructions_until_cut": getter_steps},
            "native_branch": {
                "entry": "0xffb6a0", "expected_family_initialized_by_stock": "4.4.",
                "r0": status, "comparison_output_on_exit": compare, "observed_cut": hex(v.reached),
                "iterations_including_boundary": v.steps, "stock_version_succeeded": v.reached == 0xFFB6CC,
                "trace": [mark for i, mark in enumerate(v.min_trace) if not i or mark != v.min_trace[i-1]],
            },
            "file_open_executed": False, "native_map_acceptance": False,
        }
    return {label: validate(header) for label, header in headers.items()}



def rm_original_abc(rom, abc):
    """Observe ABC comparison only after a caller supplies the exact 94 bytes."""
    from registration_cut import SECTIONS, pin
    from s4_field_291 import VM, STACK
    pins = (
        (0xE11000, 0, 0x5040, "f65291bcd10b20faaff0bed89d70c37c7d504ff92444508d0b22265eb582a267"),
        (0xE17000, 1, 0x23D7, "6c4d3f8e16f5a8599fa151dcad982a28a151c9209139523f1f5721bc95ca8130"),
        (0xE1A000, 2, 0x315, "e14e642b51048ba9d38678ba46de9395b5dd6fdaad03da3345dc55e30d5ed79d"),
    )
    expect = "9eab7460fa71524af753cf918bcea3b140f7b50563352faac71b8998f979b238"
    need(len(abc) == 171 and sha(abc[:94]) == expect and 0 in abc[64:80], "ABC control pin mismatch")
    mem = {addr: pin(rom / "RM_Handler.dll" / f"section_{index}.bin", want).ljust(size, b"\0")
           for addr, index, size, want in pins}
    for name, idx, base, extent, pin_hash in SECTIONS:
        if name == "coredll.dll":
            raw = pin(rom / name / f"section_{idx}.bin", pin_hash)
            mem[base] = raw if extent is None else raw.ljust(extent,b"\0")
    text = mem.pop(0xE11000)
    frame = STACK + 0x20

    class Reader(VM):
        def read(self, a, n):
            for lo, buf in mem.items():
                if lo <= a <= lo + len(buf) - n:
                    return bytes(self.mem.get(a+i, buf[a-lo+i]) for i in range(n))
            return super().read(a,n)

    def setup(v):
        v.put(frame + 0x10, abc[:94])
        v.put(frame + 0x108, b"\xA5" * 16)
        v.put(frame + 0x70, b"\xA5" * 16)

    v = Reader(text)
    v.base = 0xE11000
    v.run(b"", entry=0xE1217C, stop_at=0xE12216, allowed=(0xE1217C,0xE12214),
        allowed_extra=((0xE12234,0xE12266), (0xE15978,0xE15996), (0x1FCCEA8,0x1FCD09F)),
        abi={"r14":frame, "r11":0}, setup=setup, budget=2000, output_size=0)
    have = v.read(frame+0x108, 16).split(b"\0",1)[0]
    ref = v.read(frame+0x70, 16).split(b"\0",1)[0]
    need(have == ref == b"4.4" and v.regs()["r0"] == 0 and v.regs()["r11"] == 1,
         "genuine ABC post-read control did not match")
    return {
        "entry": "0xe1217c", "stop_before_cleanup": "0xe12216",
        "original_cd_7184_length": len(abc), "prefix_sha256": expect,
        "actual_readfile_executed": False, "actual_read_count_observed": False,
        "native_abbreviated_candidate": have.decode(), "native_abbreviated_reference": ref.decode(),
        "native_strcmp": v.regs()["r0"], "native_local_success_flag": v.regs()["r11"],
        "iterations_including_boundary": v.steps, "rm_full_return_observed": False,
        "scope": "bounded stock post-read comparison; no media activation or return claim",
    }

def run(repo, modules, bnl, old):
    stages = pin_api_sources(repo)
    import regional_metadata
    from registration_cut import run as replay_cold
    mf2_path = stages / "map_factory_002/H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab"
    mf2 = known_prefix(mf2_path, MF002, 94)
    need(file_sha(old) == H26_ARCHIVE, "wrong exact H26 input archive")
    with ZipFile(old) as z:
        info = z.getinfo(H26_MEMBER)
        need(info.file_size == 1_404_035, "unexpected historical MP0 size")
        old_mp0 = z.read(info)
        need(sha(old_mp0) == H26, "wrong historical MP0")
    _, _, stock_files, original_abc = regional_metadata.load(bnl, "7184")
    stock = stock_files["MP0"][1]
    need(sha(stock) == BNL_HEADER and len(stock) == 114, "wrong original header")
    replay = replay_cold(modules, stages / "one_road/s4_field_291.py")
    replay_bytes = (json.dumps(replay, indent=2, sort_keys=True) + "\n").encode()
    need(sha(replay_bytes) == COLD_RECEIPT, "upstream cold trace replay differs")
    cases = native_cases(modules, stages, {"BeNeLux_CD_7184": stock[:94],
        "exact_H26_control": old_mp0[:94], "exact_MF002_author": mf2})
    bnl_case, h26_case, mf2_case = cases.values()
    need(bnl_case["native_branch"]["stock_version_succeeded"], "original version did not advance")
    need(h26_case == mf2_case and mf2 == old_mp0[:94], "metrics change projected header behavior")
    need(mf2_case["native_branch"]["r0"] == -1 and not mf2_case["native_branch"]["stock_version_succeeded"],
         "author did not reach expected bounded refusal")
    need(any(e["stage"] == "reject_negative_status" for e in mf2_case["native_branch"]["trace"]),
         "reject branch not observed")
    return {
        "schema": "omega-mf003-native-map-header-branch-v1", "baseline_commit": BASE, "release": "NO_GO",
        "case_order": list(cases), "cases": cases,
        "separate_RM_ABC_original_control": rm_original_abc(modules, original_abc),
        "inputs": {"MF002_mp0_sha256": MF002, "H26_mp0_sha256": H26,
            "CD_7184_iso_sha256": regional_metadata.ISOS["7184"], "CD_7184_prefix114_sha256": BNL_HEADER},
        "cold_runtime_replay": {"exact_previous_receipt_sha256": sha(replay_bytes),
            "activation_wrapper": replay["cold_controls"]["activation_wrapper"],
            "actual_zone_fopen": replay["cold_controls"]["actual_zone_fopen"],
            "tested_live_Data_Manager_rejection": False},
        "not_a_metric_regression": True, "first_live_rejection": "UNKNOWN_NOT_REACHED",
        "provider_hook_or_forged_service": False, "stock_code_modified": False,
        "live_runtime_initialized": False, "disk_created": False,
    }


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    for arg in ("repo","modules","bnl","old"):
        p.add_argument(arg, type=Path)
    a = p.parse_args()
    print(json.dumps(run(a.repo, a.modules, a.bnl, a.old), indent=2, sort_keys=True))

