"""Re-run the stock post-read +64 caller on eight originals and a detached probe.

No provider or I/O result is constructed. Every unmodified physical input is a
whole ISO pinned before its logical header is read. Any scratch ABI contrast
below is explicitly *not* an ISO or an MP0, and is never written as either.
"""
from __future__ import annotations

from argparse import ArgumentParser
from pathlib import Path
from struct import unpack_from
import json
import re
import sys

from mp0_version_probe import (
    BASE, H19, H19_SHA, IDS, SIZE, SOURCE, SOURCE_EXTENT, SOURCE_SHA,
    STAGES, VERSION, build, need, read_exact, sha,
)

MF003_HELPER = "6eb4ff00958757c8741883e70dc6b70ca6b4ad368c2bbdee04f26c2593ed2311"
KINDS = ("MP0", "MG1", "MG2", "MG3", "ABC", "CL")
RM_SECTIONS = (
    (0xE11000, 0, 0x5040, "f65291bcd10b20faaff0bed89d70c37c7d504ff92444508d0b22265eb582a267"),
    (0xE17000, 1, 0x23D7, "6c4d3f8e16f5a8599fa151dcad982a28a151c9209139523f1f5721bc95ca8130"),
    (0xE1A000, 2, 0x315, "e14e642b51048ba9d38678ba46de9395b5dd6fdaad03da3345dc55e30d5ed79d"),
)
ADVANCE = (0, 1, "0xffb6cc")
INVALID = (-1, 0, "0xffb6fa")
OTHER_FAMILY = (-1, 0, "0xffb6fa")


def cslot(h, start):
    need(len(h) >= start + 16 and b"\x00" in h[start:start+16], "unbounded C slot")
    return h[start:start+16].split(b"\x00", 1)[0]


def abi_relabel(hdr, offset, label):
    need(len(hdr) == SIZE and offset in (32, 48, 64), "not a local header argument")
    need(len(label) <= 15 and all(32 <= b <= 126 for b in label), "invalid local marker")
    return hdr[:offset] + label.ljust(16, b"\x00") + hdr[offset+16:]


def result(case):
    a = case["native_branch"]
    return (a["r0"], a["comparison_output_on_exit"], a["observed_cut"])


def redact(case, header):
    # Keep only a hash for the edition ID; never publish original raw headers.
    need("plus48" in case["metadata"], "unexpected native receipt")
    del case["metadata"]["plus48"]
    case["metadata"]["plus48_visible_sha256"] = sha(cslot(header, 48))
    return case


def stock_contract_claims(rom: Path):
    """Small pinned operand proof; no installation or simulated result."""
    from registration_cut import SECTIONS, pin

    maps = {
        base: pin(rom / mod / f"section_{idx}.bin", digest)
        for mod, idx, base, _extent, digest in SECTIONS
        if mod == "NavigationRem.dll"
    }
    def get(addr, extent):
        for base, data in maps.items():
            if base <= addr <= base + len(data) - extent:
                return data[addr - base:addr - base + extent]
        raise ValueError("missing pinned static operand")

    def pointer(addr):
        return unpack_from("<I",get(addr,4))[0]

    copy_target = pointer(pointer(0x1017A14))
    compiled = pointer(0x1017A1C)
    need(get(compiled,6) == b"4.4.0\x00" and compiled == 0x10C046C
         and copy_target == 0x1FCD170, "expected stock bounded text producer mismatch")
    for addr, opcode in {
        0x1017986:0xE604, 0x1017998:0xE604, 0x1017A00:0xE604,  # three byte limits
        0x1017990:0x2E20, 0x10179A6:0x80E8, 0x1017A06:0x8084,  # terminate locals
        0xFFB6BC:0x8B01, 0xFFB6C6:0x8B01, 0xFFB6CA:0xE0FF,
    }.items():
        need(unpack_from("<H",get(addr,2))[0] == opcode, "bounded-copy/caller operand drift")
    need(pointer(0xFFB798) == 0x101796C and pointer(0xFFB7B4) == 0x10179F0
         and pointer(0xFFB7C0) == 0xFFB304 and pointer(0xFFB394) == 0xFF8898,
         "stock callsite target drift")
    return {"compatibility_field_width":16,"max_input_bytes_consumed_by_comparator":4,
            "literal":"4.4.0","literal_address":hex(compiled),
            "expected_family_constructor":"0x10179f0",
            "bounded_copy_import":hex(copy_target),
            "comparator":"0x101796c","two_dot_helper":"0x1017934",
            "next_callsite_not_executed":"0xffb6d2","next_getter_not_executed":"0xffb304"}


def next_edition_copies(rom: Path, headers: dict[str, bytes]):
    """Execute only FFB304's separate post-read edition-field copy."""
    from registration_cut import NAV, SECTIONS, pin
    from native_header_projection import ALLOWED
    from s4_field_291 import VM, OUT, STACK

    maps = {}
    for mod, idx, base, extent, digest in SECTIONS:
        raw = pin(rom / mod / f"section_{idx}.bin",digest)
        need(extent is None or len(raw) <= extent, "mapped original extent differs")
        maps[base] = raw if extent is None else raw.ljust(extent,b"\0")
    code = maps.pop(NAV)

    class Stock(VM):
        def read(self, addr, n):
            for lo, raw in maps.items():
                if lo <= addr <= lo + len(raw) - n:
                    return bytes(self.mem.get(i,raw[i-lo]) for i in range(addr,addr+n))
            return super().read(addr,n)

    def fresh():
        v = Stock(code)
        v.base = NAV
        return v

    def one(header):
        v = fresh()

        def arg(m):
            m.put(STACK + 0x14, header)
            m.put(OUT, b"\xA5" * 96)

        projection,_ = v.run(header,entry=0x10125B4,stop_at=0x101267C,
            allowed=(0x10125B4,0x101267A),allowed_extra=ALLOWED,setup=arg,
            abi={"r8":OUT},budget=3000,output_size=96)
        need(cslot(projection,48) == cslot(header,48)
             and cslot(projection,64) == cslot(header,64), "paired projection drift")
        u = fresh()

        def projected(m):
            m.put(STACK + 0x10, projection)
            m.put(OUT,b"\xA5"*16)

        # This is the cold success-path copy body only. Do not run pre-read,
        # consume a fake return flag, fill the region-0 cache or call cleanup.
        b,_ = u.run(b"",entry=0xFFB34E,stop_at=0xFFB358,allowed=(0xFFB34E,0xFFB356),
            allowed_extra=((0xFF8898,0xFF889E),(0x1FA1000,0x1FE0FFF)),
            setup=projected,abi={"r10":OUT},budget=1000,output_size=16)
        edition = cslot(header,48)
        need(b == (edition+b"\x00").ljust(16,b"\xA5"), "following edition copy not +48")
        return {"source_slot":48,"visible_len":len(edition),"visible_sha256":sha(edition),
                "header94_sha256":sha(header),"copy_steps":u.steps,
                "cache_read_or_write":False,"readfile_executed":False,
                "full_getter_status_observed":False}

    return {k:one(h) for k,h in headers.items()}


def rm_native(rom: Path, physical: dict[str, bytes]):
    """Bounded ABC post-read path, distinct from MP0 file open and full RM."""
    from registration_cut import SECTIONS, pin
    from s4_field_291 import VM, STACK

    mem = {
        addr: pin(rom / "RM_Handler.dll" / f"section_{index}.bin", digest).ljust(n, b"\x00")
        for addr, index, n, digest in RM_SECTIONS
    }
    for name, idx, base, size, digest in SECTIONS:
        if name == "coredll.dll":
            raw = pin(rom / name / f"section_{idx}.bin", digest)
            mem[base] = raw if size is None else raw.ljust(size, b"\x00")
    code = mem.pop(0xE11000)
    frame = STACK + 0x20

    class Reader(VM):
        def read(self, address, length):
            for lo, buf in mem.items():
                if lo <= address <= lo + len(buf) - length:
                    return bytes(self.mem.get(a, buf[a-lo]) for a in range(address, address + length))
            return super().read(address, length)

    def one(abc):
        need(len(abc) == SIZE and re.fullmatch(rb"[0-9]+\.[0-9]+\.[0-9]+", cslot(abc, 64)),
             "expected intact stock ABC header, not an invented address/resource")

        def setup(v):
            v.put(frame + 0x10, abc)
            v.put(frame + 0x108, b"\xA5" * 16)
            v.put(frame + 0x70, b"\xA5" * 16)

        v = Reader(code)
        v.base = 0xE11000
        v.run(b"",entry=0xE1217C,stop_at=0xE12216,allowed=(0xE1217C,0xE12214),
              allowed_extra=((0xE12234,0xE12266),(0xE15978,0xE15996),(0x1FCCEA8,0x1FCD09F)),
              abi={"r14":frame,"r11":0},setup=setup,budget=2000,output_size=0)
        value = cslot(v.read(frame + 0x108,16),0)
        expect = cslot(v.read(frame + 0x70,16),0)
        regs = v.regs()
        need(value == expect == b"4.4" and regs["r0"] == 0 and regs["r11"] == 1,
             "stock ABC original didn't reach the expected local compare")
        return {"readfile_executed":False, "entry":"0xe1217c", "stop_before_cleanup":"0xe12216",
                "physical_abc_prefix94_sha256":sha(abc), "native_abbreviated_argument":value.decode(),
                "native_expected":expect.decode(),"strcmp":regs["r0"],"local_result":regs["r11"],
                "instructions":v.steps}

    return {k: one(physical[k]) for k in IDS}


def run(repo, modules, paths):
    need(tuple(sorted(paths)) == IDS, "provide eight unique ID=path originals")
    need(all(path.suffix.lower() == ".iso" for path in paths.values()),
         "only exact original ISO transport outputs/read-only images")
    old_helper = repo / STAGES / "map_factory_003/native_map_header_branch.py"
    read_exact(old_helper, MF003_HELPER, 1 << 20)
    sys.path.insert(0, str(old_helper.parent))
    from native_map_header_branch import native_cases, pin_api_sources
    stages = pin_api_sources(repo)
    import regional_metadata as media

    fragment, writer = build(repo)
    source = read_exact(repo / SOURCE, SOURCE_SHA, SOURCE_EXTENT)[:SIZE]
    h19 = json.loads(read_exact(repo / H19, H19_SHA, 1 << 20))
    h19_rows = {r["id"]: r for r in h19["corpus"]}
    media_meta, headers = {}, {}

    for edition in IDS:
        # Rehash current physical ISO and independently recompute the H19 MP0
        # 114-byte original prefix pin. No reuse of projected JSON as native ABI.
        _, _, resources, abc = media.load(paths[edition], edition)
        raw_mp0 = resources["MP0"][1]
        historical = h19_rows[edition]
        need(historical["iso_sha256"] == media.ISOS[edition]
             and sha(raw_mp0) == historical["header_sha256"]
             and raw_mp0[VERSION].hex() == historical["version64"], "original/header identity changed")
        need(abc[:SIZE] == resources["ABC"][1][:SIZE], "ABC first header path disagreement")
        need(all(len(resources[k][1]) >= SIZE for k in KINDS), "short original header")
        edition_hash = sha(cslot(raw_mp0, 48))
        need(all(sha(cslot(resources[k][1],48)) == edition_hash for k in KINDS),
             "original intra-edition token prospect differs")
        for k in KINDS:
            headers[f"{edition}_{k}"] = resources[k][1][:SIZE]
        # The underlying original physical file shape is metadata only here.
        media_meta[edition] = {"iso_sha256":media.ISOS[edition],
                              "mp0_prefix114_sha256":sha(raw_mp0),
                              "mp0_projected_edition_sha256":edition_hash}

    need(len({v["mp0_projected_edition_sha256"] for v in media_meta.values()}) == len(IDS),
         "the corpus no longer distinguishes each edition")
    # CL typed header is a known cross-type, same-family contrast. Its real
    # field shown below is not a new author revision assignment.
    original_cl = cslot(headers["7184_CL"],64)
    need(original_cl != cslot(fragment, 64), "no stock other-subtype control")
    controls = {
        "unchanged_author_prefix": source,
        "detached_author_probe": fragment,
        "same_author_probe_plus32_only": abi_relabel(fragment, 32, b"LAB-FMT"),
        "same_author_probe_plus48_only": abi_relabel(fragment, 48, b"LAB-EDITION"),
        "same_author_probe_no_second_dot": abi_relabel(fragment, 64, b"4.4"),
        "same_author_probe_second_dot_beyond_four_bytes": abi_relabel(fragment, 64, b"4.4X.3"),
        "same_author_probe_other_family": abi_relabel(fragment, 64, b"4.5.3"),
        "same_author_probe_other_stock_type_revision": abi_relabel(fragment, 64, original_cl),
    }
    cases = native_cases(modules, stages, {**headers, **controls})
    need(all(result(cases[k]) == ADVANCE for k in headers), "stock ABI family result differs")
    expected = {
        "unchanged_author_prefix": INVALID,
        "detached_author_probe": ADVANCE,
        "same_author_probe_plus32_only": ADVANCE,
        "same_author_probe_plus48_only": ADVANCE,
        "same_author_probe_no_second_dot": INVALID,
        "same_author_probe_second_dot_beyond_four_bytes": INVALID,
        "same_author_probe_other_family": OTHER_FAMILY,
        "same_author_probe_other_stock_type_revision": ADVANCE,
    }
    for k,v in expected.items():
        need(result(cases[k]) == v, "native discrimination differs: " + k + " " + repr(result(cases[k])))
        trace = {entry["stage"] for entry in cases[k]["native_branch"]["trace"]}
        if k == "same_author_probe_other_family":
            need({"reject_zero_comparison"} <= trace and "reject_negative_status" not in trace,
                 "valid other family did not use mismatch rather than syntax branch")
        elif v == INVALID:
            need("reject_negative_status" in trace and "reject_zero_comparison" not in trace,
                 "malformation did not use syntax rather than mismatch branch")
    need(all(not cases[k]["file_open_executed"] and not cases[k]["native_map_acceptance"]
             for k in cases), "wrong evidence scope")
    need(all(cases[f"{k}_MP0"]["native_branch"]["expected_family_initialized_by_stock"] == "4.4."
             for k in IDS), "independent compiled-in expected family differs")
    def original(k, kind):
        key = f"{k}_{kind}"
        r = redact(cases[key], headers[key])
        b = r["native_branch"]
        return {"prefix94_sha256":r["prefix_sha256"], "metadata":r["metadata"],
                "r0":b["r0"],"compatible":b["comparison_output_on_exit"],
                "boundary":b["observed_cut"],"caller_steps":b["iterations_including_boundary"],
                "projection_steps":r["native_header_projection"]["instructions_until_cut"],
                "getter_steps":r["native_version_getter"]["instructions_until_cut"],
                "readfile_executed":False}
    oem_cases = {k:{kind:original(k,kind) for kind in KINDS} for k in IDS}
    rm = rm_native(modules, {k: headers[f"{k}_ABC"] for k in IDS})
    contrast = {k:redact(cases[k],v) for k,v in controls.items()}
    edition_inputs = {f"{k}_MP0":headers[f"{k}_MP0"] for k in IDS}
    edition_inputs |= {
        k: controls[k] for k in ("detached_author_probe","same_author_probe_plus32_only",
                                 "same_author_probe_plus48_only")
    }
    edition_copies = next_edition_copies(modules,edition_inputs)
    need(edition_copies["detached_author_probe"]["visible_len"] == 0
         and edition_copies["same_author_probe_plus32_only"]["visible_len"] == 0
         and edition_copies["same_author_probe_plus48_only"]["visible_sha256"] == sha(b"LAB-EDITION"),
         "edition control is not independent of the compatibility token")
    return {
        "schema":"mf004-native-mp0-compatibility-caller-v1",
        "base_commit":BASE,
        "source_mp0_sha256":SOURCE_SHA,
        "release":"NO_GO",
        "scope":"bounded post-read stock projection->version getter->comparator caller; no live session",
        "stock_static_operands":stock_contract_claims(modules),
        "originals":media_meta, "native_typed_header_arguments":oem_cases,
        "native_removable_media_abc_originals":rm,
        "native_author_header_argument_controls":contrast,
        "additional_separate_next_getter_copy_abi":{
            "entry":"0xffb34e","stop_before":"0xffb358","source_offset_in_projection":48,
            "caller":"0xffb6d2","getter_entry_not_replayed":"0xffb304",
            "cases":edition_copies,
        },
        "gates":{"live_provider":False,"native_mp0_file_open":False,
                 "local_plus64_probe_reaches_next_branch":True,"native_registration":False,
                 "author_revision_or_edition_semantics_complete":False,
                 "full_mp0_written":False,"firmware_or_provider_modified":False},
        "probe":writer["output"],
        "counts":{"stock_MP0_header_passes":len(IDS), "original_native_ABC_local_matches":len(rm),
                  "stock_ABI_headers":len(headers),"local_author_argument_tests":len(controls),
                  "separate_post_read_edition_copies":len(edition_copies)},
    }


def main():
    p = ArgumentParser(description=__doc__)
    p.add_argument("--repo", type=Path, required=True)
    p.add_argument("--rom", type=Path, required=True)
    p.add_argument("--iso", action="append", required=True, metavar="ID=PATH")
    a = p.parse_args()
    paths = {}
    for arg in a.iso:
        edition, sep, path = arg.partition("=")
        need(sep and edition in IDS and edition not in paths and path, "unexpected ISO argument")
        paths[edition] = Path(path)
    print(json.dumps(run(a.repo, a.rom, paths),sort_keys=True,indent=2))


if __name__ == "__main__":
    main()
