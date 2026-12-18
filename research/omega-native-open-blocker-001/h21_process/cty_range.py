"""Run an unchanged CTY range calculator on pinned decoded header input.

Only caller-owned integers/buffers are supplied. No RM, file handles, virtual
provider state, runtime substitutions, or map writes. The host ZIP1 reader
provides header/row evidence, not an OEM read or OEM decompression.
"""

import argparse
import hashlib
import io
import json
import struct
import sys
import zipfile
from pathlib import Path

VM_SHA = "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"
ZIP1_SHA = "adc50161475e32238528e1c79c8c57850c13e41c2a463a7fe56ddc71ec081a94"
NAV_SHA = "91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9"
FIXTURES = {
    "BNL": "c18a135b1ae7c1bca715bd426a01bff2d508bf34e4b961163581b535898e7da7",
    "CE": "fed8147ef5a8b141b06080a1fe405f598d5d27f2baa00278002ef92c5049dda6",
    "SC": "3ea03c66c082a1a87e0aae68d860b1f5f08698b4e10f15d5036c68979d7bb75b",
}
AUTHOR_PINS = {
    "Kharkiv": ("fb7cf48803bdf46e1b896495904842e889693e57408d590c742b90b4c0e2ac1d",
                "55db89bc4426a1ddf291d2dee4bbe570884732ccabc087035d0ed354e8b62a93"),
    "Kharkiv-Pisochyn": ("b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c",
                         "9ca79b4ecf9405c38b3b022f9e4469b9bfc4aa1f69b4f9c920360cf4a22dd836"),
}
HEADER, STRIDE = 94, 178

def sha(b):
    return hashlib.sha256(b).hexdigest()

def read_pinned(path, digest):
    data = path.read_bytes()
    if sha(data) != digest:
        raise ValueError("input revision: " + path.name)
    return data

def stock_cty(edi, path):
    return read_pinned(path, FIXTURES[edi]), "immutable OEM ZIP1 input"

def author_cty(edi, path):
    archive_pin, member_pin = AUTHOR_PINS[edi]
    with zipfile.ZipFile(io.BytesIO(read_pinned(path, archive_pin))) as bundle:
        manifest = json.loads(bundle.read("H6-MANIFEST.json"))
        if manifest.get("native_accepted") is not False or manifest.get("drivable") is not False:
            raise ValueError("not an H6 laboratory manifest")
        content = bundle.read("CTY.NON_DRIVABLE.zip1lab")
    if sha(content) != member_pin or manifest["resources"]["CTY"]["output_sha256"] != member_pin:
        raise ValueError("H6 CTY member revision mismatch")
    return content, "immutable author H6 ZIP1 input"

def run(nav_path, vm_dir, reader_dir, files, author_files):
    read_pinned(vm_dir / "s4_field_291.py", VM_SHA)
    read_pinned(reader_dir / "zip1.py", ZIP1_SHA)
    sys.path[:0] = [str(vm_dir.resolve()), str(reader_dir.resolve())]
    from s4_field_291 import VM, OUT, STACK
    from zip1 import read_index, read_window
    nav = read_pinned(nav_path, NAV_SHA)
    answer = {"scope": "stock range arguments; host ZIP1 windows; no stock read/decode or registration", "fixtures": {}}
    fixtures = {edi: stock_cty(edi, path) for edi, path in files.items()}
    fixtures.update({edi: author_cty(edi, path) for edi, path in author_files.items()})
    for edi, (blob, provenance) in fixtures.items():
        data = io.BytesIO(blob)
        index = read_index(data)
        window = lambda start, size: read_window(data, index, start, size, page_profile="native_equal_size_stored")
        wire = window(0, HEADER)
        kind, rows, bound = struct.unpack_from("<HII", wire, 84)
        if kind != 3 or bound != index.logical_size_bytes or bound != HEADER + STRIDE * rows:
            raise ValueError("fixture CTY header")
        cases = []
        nback = min(2, rows)
        controls = [
            ("forward_inclusive", 0, 1, 3, 0, bound, True),
            ("backward_inclusive_last", rows - 1, nback, 2, rows - nback, bound, True),
            ("past_extent", rows + 1, 1, 3, None, bound, False),
        ]
        if rows >= 2:
            controls.insert(1, ("forward_exclusive", 0, 1, 1, 1, bound, True))
            controls.append(("caller_bound_zero", rows - 1, 1, 3, None, 0, False))
        for case, row, count, flags, expected_row, limit, valid in controls:
            def setup(v):
                v.put(STACK + 16, struct.pack("<II", OUT, OUT + 4))
                v.put(OUT, struct.pack("<II", 0xA5A5A5A5, count))
            vm = VM(nav)
            vm.base = 0xFD1000
            result, _ = vm.run(b"", entry=0xFFF32C, allowed=(0xFFF32C, 0xFFF3BC),
                               abi={"r4": row, "r5": STRIDE, "r6": flags, "r7": limit},
                               setup=setup, budget=100, output_size=8)
            actual_offset, actual_count = struct.unpack("<II", result)
            status = vm.regs()["r0"]
            expected = (0, HEADER + STRIDE*expected_row) if valid else (0xFFFFFFFF, 0xA5A5A5A5)
            if (status, actual_offset) != expected or actual_count != count:
                raise ValueError(f"stock divergence {case}: {(status, actual_offset, actual_count)} != {expected + (count,)}")
            receipt = dict(case=case, row=row, flags=flags, count=actual_count, stock_status=0 if valid else -1,
                           file_offset=actual_offset if valid else None, steps=vm.steps)
            if valid:
                receipt["host_row_window_sha256"] = sha(window(actual_offset, actual_count * STRIDE))
            cases.append(receipt)
        answer["fixtures"][edi] = dict(provenance=provenance, physical_sha256=sha(blob), rows=rows, wire_plus_90=bound, cases=cases)
    return answer

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("nav", "vm_dir", "zip1_dir", "bnl_cty", "ce_cty", "sc_cty"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--h6-kharkiv", type=Path)
    parser.add_argument("--h6-dual", type=Path)
    a = parser.parse_args()
    authors = {"Kharkiv": a.h6_kharkiv, "Kharkiv-Pisochyn": a.h6_dual}
    if (a.h6_kharkiv is None) != (a.h6_dual is None):
        parser.error("supply both H6 archives or neither")
    if a.h6_kharkiv is None:
        authors = {}
    print(json.dumps(run(a.nav, a.vm_dir, a.zip1_dir, {"BNL": a.bnl_cty, "CE": a.ce_cty, "SC": a.sc_cty}, authors),
                     sort_keys=True, indent=2))

if __name__ == "__main__":
    main()
