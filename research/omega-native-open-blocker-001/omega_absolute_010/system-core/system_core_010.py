"""Bounded execution of the unmodified NK ROMHDR, cold RAM layout and arena producers.

Component boundary only. No injected process data, live W32A, handle, bus
answer, privilege transition, loader or claim of a real cold startup.
"""
import argparse
from collections import Counter
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import runpy
from struct import unpack
import subprocess

BASE = "8768613593da0e81b8aa71d5d656eb06712d28c3"
ROM = "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
MAP = "e73f879b00b8ec4e042163075df0bc0c4304c32b28815e67b2f99ba775d28738"
PINS = {
    "research/geometry_breakthrough/module_recovery_v13/recover_modules.py":
        "90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b",
    "research/omega-native-open-blocker-001/one_road/s4_field_291.py":
        "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8",
}
KDATA = 0x8d4f1800
LAYOUT_PAGE = 0x8d4fe000
RAM = (0x8d4f0000, 0x90000000)
TOC = 0x8d2f66cc
STACK = 0x8d4f17e0
FIRST_PAIR = (0x8d4f8e84, 0x8d4f8e8c)
ROMHDR_STATE = (0x8d4f1c00, 0x8d4fdbe4)
LAYOUT = 0x8c204a48
ARENA_CALLER = 0x8c1f6f34
ORIGINAL_ARENA_RETURN = 0x8c1f6f78


def hx(value):
    return f"0x{value:08x}"


def digest(data):
    return sha256(data).hexdigest()


def require(condition, explanation):
    if not condition:
        raise ValueError(explanation)


def pin(path, expected):
    raw = path.read_bytes()
    require(digest(raw) == expected, f"input SHA-256 mismatch: {path.name}")
    return raw


class MemoryBoundary(Exception):
    def __init__(self, pc, operation, address, length):
        self.receipt = {"pc": hx(pc), "operation": operation,
                        "address": hx(address), "bytes": length}
        super().__init__(str(self.receipt))


def checked_rom(repo, decoded):
    require(subprocess.check_output(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip() == BASE,
        "not exact OMEGA 009")
    path1, path2 = tuple(PINS)
    for p, h in PINS.items():
        pin(repo / p, h)
    pin(decoded / "address_map.json", MAP)
    Image = runpy.run_path(str(repo / path1))["Image"]
    rom = Image(decoded)
    require(digest(rom.b) == ROM, "ROM bytes are not the pinned revision")
    return rom, repo / path2


def dw(read, address):
    return int.from_bytes(read(address, 4), "little")


def p1_data_address(addr):
    """Area3 direct P1/P2, not a software U0 mapping or generic MMU."""
    return addr - 0x20000000 if 0xac000000 <= addr < 0xb0000000 else addr


def oracle(rom):
    # ROMHDR RAM bounds and the one nonzero filesystem split byte. For this
    # exact case there is no OEM-provided extension (the stock leaf returns 0).
    start, free, end = unpack("<III", rom.read(TOC + 20, 12))
    ratio = list(rom.read(TOC + 0x38, 4))
    require((start, free, end) == (RAM[0], LAYOUT_PAGE, RAM[1]) and
            ratio == [128, 0, 0, 0], "not the same source RAM contract")
    lo = free + 4096
    total = (end - lo) // 4096
    require(total > 1536, "this control is not the largest split-table case")
    fs_pages = 512 * ratio[0] // 256
    page_table_bytes = (total - fs_pages - 1)
    metadata_page_count = (page_table_bytes + 4095) // 4096
    arena = end - 4096 * metadata_page_count
    return {
        "romhdr_ram_start": hx(start), "romhdr_ram_free": hx(free), "romhdr_ram_end": hx(end),
        "reserved_split_bytes": 4096 * fs_pages,
        "space_record_end": hx(end & 0x1fffffff),
        "space_record_start": hx((lo + 4096 * fs_pages) & 0x1fffffff),
        "space_record_aux": hx(lo & 0x1fffffff),
        "arena_management_bytes": page_table_bytes,
        "arena_metadata_pages": metadata_page_count, "arena_cursor_top": hx(arena)
    }


def runner(rom, vm):
    class Probe(vm["VM"]):
        def __init__(self, cold_byte):
            super().__init__(b"")
            self.cold_byte = cold_byte
            self.cold_reads = []
            self.stores = []
            self.entries = Counter()

        def _prepare_run(self, row, entry, abi, setup, output_size):
            require(row == b"" and setup is None and output_size == 0,
                    "execution boundary is not a fixture importer")
            self.reg.clear()
            self.unique.clear()
            self.steps = 0
            self.entries = Counter()
            self.cold_reads.clear()
            self.stores.clear()
            for n, v in dict(abi or {}, r15=STACK, PR=vm["SENTINEL"]).items():
                self.set(self.ctx.registers[n], v)
            return entry

        def read(self, a, length):
            if a == self.pc and length == 2:
                self.entries[a] += 1
            dest = p1_data_address(a)
            if ram_span(dest, length):
                if all(dest+i in self.mem for i in range(length)):
                    return super().read(dest, length)
                if self.pc == 0x8c204a68 and dest == LAYOUT_PAGE and length == 4:
                    # Only the caller-owned cold page discriminator. Two
                    # non-1 patterns are tested; no OEM state is supplied.
                    self.cold_reads.append([hx(self.pc), hx(a), length, self.cold_byte])
                    return bytes([self.cold_byte]) * length
                raise MemoryBoundary(self.pc, "no_native_ram_producer", a, length)
            if rom.base <= dest <= dest+length <= rom.meta["end"]:
                return rom.read(dest, length)
            raise MemoryBoundary(self.pc, "unavailable_address", a, length)

        def put(self, a, data):
            dest = p1_data_address(a)
            if not ram_span(dest, len(data)):
                raise MemoryBoundary(self.pc, "write_outside_area3_ram", a, len(data))
            if dest in FIRST_PAIR or dest in (0x8d4f9f3c, 0x8d4f9f98, 0x8d4f9ff4):
                self.stores.append([hx(self.pc), hx(a), len(data), hx(int.from_bytes(data, "little"))])
            super().put(dest, data)

    return Probe


def ram_span(a, n):
    return n > 0 and RAM[0] <= a <= a+n <= RAM[1]


COPY = (0x8c2157e8, 0x8c2159ae)
ZERO = (0x8c2159b0, 0x8c215ad6)
SCOPE = {
    "romhdr": ((0x8c1f7638, 0x8c1f763e), (0x8c2048ec, 0x8c204954), COPY, ZERO),
    "kdata": (ZERO,),
    "layout": ((LAYOUT, 0x8c204eb4), (0x8c204998, 0x8c204a42), (0x8c1f4528, 0x8c1f452a), COPY),
    "arena": ((ARENA_CALLER, ORIGINAL_ARENA_RETURN-2), (0x8c20e1d8, 0x8c20e242),
              (0x8c20af30, 0x8c20b046), ZERO),
}


def stock_slice(v, label, entry, abi=None, stop=None):
    spans = SCOPE[label]
    kw = {} if stop is None else {"stop_at": stop}
    boundary = None
    try:
        v.run(b"", entry=entry, abi=abi, allowed=spans[0], allowed_extra=spans[1:],
              output_size=0, budget=60000, **kw)
    except MemoryBoundary as e:
        boundary = e.receipt
    return {"entry": hx(entry), "completed": boundary is None, "vm_steps": v.steps,
            "boundary": boundary, "observed_native_stores": v.stores[:],
            "cold_layout_page_discriminator_reads": v.cold_reads[:]}


def run(repo, decoded):
    rom, vm_file = checked_rom(repo, decoded)
    require(version("pypcode") == "3.3.3", "pinned PyPcode 3.3.3 required")
    vm = runpy.run_path(str(vm_file))
    oracle_result = oracle(rom)
    Probe = runner(rom, vm)
    actual = {}
    for cold_byte in (0, 0xa5):
        v = Probe(cold_byte)
        # The boot call at 8c1f7614 takes the literal KData base loaded by
        # 8c1f75fc and the 0x380 length at 8c1f7608. Here run only that zero
        # leaf (no CCR in its caller delay slot), with the real call ABI.
        require(rom.read(0x8c1f76f0, 8) == bytes.fromhex("00184f8db059218c") and
                rom.read(0x8c1f7700, 2) == b"\x80\x03" and
                rom.read(0x8c1f7614, 2) == b"\x0b\x40", "native KData clear ABI")
        k = stock_slice(v, "kdata", ZERO[0], {"r4": KDATA, "r5": 0, "r6": 0x380})
        require(k["completed"] and v.read(KDATA, 0x380) == bytes(0x380), "KData clear failed")
        hdr = stock_slice(v, "romhdr", 0x8c1f7638, stop=0x8c1f7640)
        require(hdr["completed"] and dw(v.read, 0x8d4f9f3c) == RAM[1], "native ROMHDR completion")
        ini_sha = digest(v.read(ROMHDR_STATE[0], ROMHDR_STATE[1]-ROMHDR_STATE[0]))
        require(ini_sha == "8b771b431dcb6a25769bb2fdec43c2805a2448d97ea91c92c4f9c623bc318b1f",
                "regression: actual ROMHDR data changed")
        m = stock_slice(v, "layout", LAYOUT)
        require(m["completed"] and v.entries[0x8c1f4528] == 1 and v.entries[0x8c1f452a] == 0 and
                dw(v.read, 0x8d4f9f98) == 1 and dw(v.read, 0x8d4f9f9c) == 0x8d4f9f60,
                "stock layout must build exactly one ordinary RAM space")
        require(rom.read(0x8c1f4528, 4) == bytes.fromhex("0b0000e0"), "OEM fallback leaf changed")
        m["layout_native_oem_probe"] = "0x8c1f4528 (stock return 0, no host result)"
        m["space_record_words"] = [hx(dw(v.read, a)) for a in (0x8d4f9f60,0x8d4f9f64,0x8d4f9f68)]
        require(m["space_record_words"] == [oracle_result[k] for k in
                ("space_record_start", "space_record_end", "space_record_aux")], "independent space record")
        m["native_layout_header_sha256"] = digest(v.read(LAYOUT_PAGE, 0x50))
        # The actual memory-layout state is reused, without resetting the
        # bytes or reseeding a magic word. The optional-memory probe is still called.
        warm = stock_slice(v,"layout",LAYOUT)
        require(warm["completed"] and v.entries[0x8c204b6e] == 1 and
                v.entries[0x8c1f4528] == 1 and warm["cold_layout_page_discriminator_reads"] == [],
                "stock warm layout could not reuse its own header")
        require(warm["vm_steps"] < m["vm_steps"], "cold/warm distinction lost")
        a = stock_slice(v, "arena", ARENA_CALLER, stop=ORIGINAL_ARENA_RETURN)
        expected = oracle_result["arena_cursor_top"]
        pair = [hx(dw(v.read, addr)) for addr in FIRST_PAIR]
        require(a["completed"] and pair == [expected,expected] and a["observed_native_stores"] ==
                [["0x8c20aff2","0x8d4f8e84",4,expected],["0x8c20aff8","0x8d4f8e8c",4,expected]],
                "native arena cursor/limit provenance or value changed")
        a["pair_after"] = pair
        actual[hx(cold_byte)] = {"kdata_init":k,"romhdr":hdr,"romhdr_data_sha256":ini_sha,
            "native_layout":m,"warm_layout_reuse":warm,"actual_allocator_initialization":a}

    # Removing an actual producer, rather than injecting an invalid kernel
    # object, must leave the first missing read deterministic.
    no_kd = Probe(0)
    require(stock_slice(no_kd,"romhdr",0x8c1f7638,stop=0x8c1f7640)["completed"] and
            stock_slice(no_kd,"layout",LAYOUT)["completed"], "negative preparation")
    bad = stock_slice(no_kd,"arena",ARENA_CALLER,stop=ORIGINAL_ARENA_RETURN)
    require(bad["boundary"] == {"pc":"0x8c20afd6","operation":"no_native_ram_producer",
                               "address":"0x8d4f1b2c","bytes":4} and
            not bad["observed_native_stores"], "arena unexpectedly passed without clear")
    no_layout = Probe(0)
    require(stock_slice(no_layout,"kdata",ZERO[0],{"r4":KDATA,"r5":0,"r6":0x380})["completed"] and
            stock_slice(no_layout,"romhdr",0x8c1f7638,stop=0x8c1f7640)["completed"], "layout negative")
    bad_layout = stock_slice(no_layout,"arena",ARENA_CALLER,stop=ORIGINAL_ARENA_RETURN)
    require(bad_layout["completed"] and not bad_layout["observed_native_stores"] and
            [dw(no_layout.read,addr) for addr in FIRST_PAIR] == [0,0],
            "omitting authentic layout should leave no arena span")
    bad_layout["pair_after"] = ["0x00000000","0x00000000"]
    return {
        "schema": "omega010-ram-layout-component-v1", "base_commit": BASE, "rom_sha256": ROM,
        "scope": "separate ABI slices with a continuing physical RAM image; no live OS or MMU model",
        "oracle": oracle_result, "positive_controls": actual,
        "negative_no_kdata_clear": bad, "negative_no_layout_producer": bad_layout,
        "generated_thread_identity": False, "first_object_allocation_attempted": False,
        "physical_or_live_storage": False, "w32a_registered": False, "gates_passed":[], "release":"NO_GO"
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("repo", type=Path)
    p.add_argument("decoded", type=Path)
    a = p.parse_args()
    print(json.dumps(run(a.repo,a.decoded),sort_keys=True,indent=2))
