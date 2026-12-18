"""Execute the unchanged TYP stride and range selector; stop before file access."""
import argparse
import io
import json
import struct
import sys
from pathlib import Path
from cty_range import NAV_SHA, VM_SHA, ZIP1_SHA, read_pinned, sha

NAV_DATA_SHA = "f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3"
CORE_SHA = "9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f"
FIXTURES = {
    "BNL": "69c56d9e5f1dd776a3df1ac6a34243813f485b9dbc634ac8547909c6060057ca",
    "CE": "535cbaa2c1d7769128b716ce36ec587f4a984c72cd75daaaaa3c473f6feebdf6",
    "SC": "be5ba3e137f3a31b5a46a28659cea84cc2e34aae42af1b3631a8163924777e3f",
}

def run(root, vm_dir, zip1_dir, sources):
    read_pinned(vm_dir / "s4_field_291.py", VM_SHA)
    read_pinned(zip1_dir / "zip1.py", ZIP1_SHA)
    sys.path[:0] = [str(vm_dir.resolve()), str(zip1_dir.resolve())]
    from s4_field_291 import VM, NODE, OUT
    from zip1 import read_index, read_window
    nav, data, core = (
        read_pinned(root / "NavigationRem.dll/section_0.bin", NAV_SHA),
        read_pinned(root / "NavigationRem.dll/section_2.bin", NAV_DATA_SHA),
        read_pinned(root / "coredll.dll/section_0.bin", CORE_SHA),
    )

    class Linked(VM):
        def read(self, addr, length):
            for base, segment in ((0x10D7000, data), (0x1FA1000, core)):
                if base <= addr <= base + len(segment) - length:
                    return segment[addr - base:addr - base + length]
            return super().read(addr, length)

    hits = []
    def execute(label, edition_token, extent, ordinal, stride, allowed):
        # Direct entry at the selector, not after any emulated runtime success.
        # The caller owns this header view and supplies an ordinary output
        # pointer; no handle, status, or device state is synthesized.
        header = bytearray(96)
        header[48:64] = edition_token.ljust(16, b"\0")
        struct.pack_into("<I", header, 92, extent)
        v = Linked(nav)
        v.base = 0xFD1000
        stop = 0x10165AA if allowed else 0x1016596
        v.run(header, entry=0x101654A, stop_at=stop,
              allowed=(0x101654A, 0x10165AC), allowed_extra=((0x1FC7068, 0x1FC70DA),),
              abi={"r9": NODE, "r10": 0, "r12": OUT, "r13": ordinal},
              setup=lambda v: v.put(OUT, struct.pack("<I", OUT+4)), output_size=8, budget=400)
        regs = v.regs()
        if allowed and (regs["r6"], regs["r0"]) != (94 + ordinal*stride, 0x101271C):
            raise ValueError("stock call-site arguments diverged")
        if not allowed and regs["r4"] != ordinal*stride:
            raise ValueError("stock rejected at wrong stride")
        hits.append(dict(case=label, ordinal=ordinal, stride=stride, steps=v.steps,
                         planned_logical_offset=regs["r6"] if allowed else None,
                         stop=hex(stop), stock_file_call_executed=False))
        return hits[-1]

    for edi, path in sources.items():
        src = io.BytesIO(read_pinned(path, FIXTURES[edi]))
        index = read_index(src)
        read = lambda a, b: read_window(src, index, a, b, page_profile="native_equal_size_stored")
        head = read(0, 94)
        kind, count, extent = struct.unpack_from("<HII", head, 84)
        if kind != 1 or extent != index.logical_size_bytes or (extent - 94) != count*54:
            raise ValueError("TYP reference extent")
        token = head[48:64]
        hit = execute(edi + "-last", token, extent, count-1, 54, True)
        hit["host_row_sha256"] = sha(read(hit["planned_logical_offset"], 54))
        hit["source_sha256"] = FIXTURES[edi]
        execute(edi + "-past", token, extent, count+2, 54, False)

    for token, stride in [(b"AUTHOR", 46), (b"AUTHOR.0", 46), (b"AUTHOR.1", 54),
                          (b"AUTHOR.-1", 46)]:
        execute("caller-only/" + token.decode(), token, 94 + 6*stride, 5, stride, True)
    return {"scope": "stock TYP lookup range selector, no stock media read or author metadata authority",
            "cases": hits}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("rom_modules", "vm_dir", "zip1_dir", "bnl_typ", "ce_typ", "sc_typ"):
        p.add_argument(name, type=Path)
    a = p.parse_args()
    print(json.dumps(run(a.rom_modules, a.vm_dir, a.zip1_dir,
                         {"BNL": a.bnl_typ, "CE": a.ce_typ, "SC": a.sc_typ}), sort_keys=True, indent=2))

if __name__ == "__main__":
    main()
