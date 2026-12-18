"""Replay isolated stock NavigationRem parcel ordering for untouched regional controls.

The host loads the pinned originals and maps byte-equivalent rectangle inputs.
No FILESYS, provider dispatch, initialization result, or destination is simulated.
"""
import argparse
import json
from pathlib import Path
import struct

from native_address import MP0_SHA, RD_SHA, digest, pin, vm_factory

WORLD = (0x101B3F0, 0x101B426)
MP0_RECT = (0x104D588, 0x104D63E)
RD_RECT = (0xFFE600, 0xFFE692)
TREE = (0x10204E8, 0x1020562)
TREE_EXTRA = ((0x1020354, 0x10204E6), (0x1000464, 0x1000536))
TREE_CALLBACKS = (0x1000464, 0x10004E4, 0x10004EC)
TABLE, QUERY, DIRECTORY, ROOT_BOUNDS = (0x16000000, 0x16100000, 0x16200000, 0x16300000)
G0, G1 = 0x10DEDF8, 0x10DEE20

BNL_CASES = (
    (357959, (343, 5527)), (67039, (140, 1130)),
    (75426, (578, 1158)), (23092, (133, 4313, 134, 4324)),
)
SC_HELSINKI = (208, 3347, 13392, 6696, 13394, 1674, 6699, 13399, 13400, 13403, 13405)
SC_CASES = (
    (954510, SC_HELSINKI), (954511, SC_HELSINKI),
    (955077, (13394,)), (955078, (13394,)),
)
EDITIONS = {
    "bnl": ("BNLZ.MP0", MP0_SHA, "BNL.RD", RD_SHA, 7766, BNL_CASES),
    "sc": ("SCZ.MP0", "d80baf4f2227bd06d87f8815370b14f01562aa8e3bf491aa6db99cd0bfb4c97a",
           "SC.RD", "ba7813d6f75ee4cb57f97394184287196010a1d4685dc5c214dbcd6abd70a4db",
           17697, SC_CASES),
}


def preorder_hits(boxes, rect):
    """Independent order oracle: brute-force closed boxes, then heap preorder."""
    a, b, c, d = rect
    hits = {
        j for j, (x, y, z, w) in enumerate(boxes)
        if max(a, x) <= min(c, z) and max(b, y) <= min(d, w)
    }

    def walk(index):
        if index < len(boxes):
            if index in hits:
                yield index
            yield from walk(2 * index + 1)
            yield from walk(2 * index + 2)

    result = tuple(walk(0))
    if len(result) != len(hits):
        raise ValueError("oracle traversal did not cover all intersections")
    return result


def run(modules, vm_path, db, edition="bnl"):
    mp0_name, mp0_sha, rd_name, rd_sha, expected_count, cases = EDITIONS[edition]
    factory, node, out, stack = vm_factory(modules, vm_path)
    mp0 = pin(db / mp0_name, mp0_sha)
    rd = pin(db / rd_name, rd_sha)
    n = struct.unpack_from("<I", mp0, 86)[0]
    if n != expected_count or 114 + n * 24 > len(mp0):
        raise ValueError("unexpected original directory")
    box_rows = tuple(mp0[114 + i * 24:130 + i * 24] for i in range(n))
    boxes = tuple(struct.unpack("<4i", row) for row in box_rows)
    if any(x > z or y > w for x, y, z, w in boxes):
        raise ValueError("invalid ordered original box")
    directory = b"".join(box_rows)

    # Normalizer 101AF4C calls 104D588 on the first 16 bytes of each directory row.
    # The four wire LE32 fields and memory LE32 fields coincide. Execute the leaf
    # on all observed hits plus directory endpoints; full file/allocator path is out of scope.
    leaf_controls = sorted({0, n - 1, *(i for _, order in cases for i in order)})
    leaf_steps = {}
    for i in leaf_controls:
        v = factory()
        data, _ = v.run(box_rows[i], entry=MP0_RECT[0], allowed=MP0_RECT,
                        abi={"r4": out, "r5": node}, budget=128, output_size=16)
        if data != box_rows[i]:
            raise ValueError(f"stock rectangle normalization mismatch for {i}")
        leaf_steps[i] = v.steps

    start_vm = factory()
    start_vm.run(b"", entry=WORLD[0], allowed=WORLD, abi={"r4": out}, budget=100, output_size=32)
    basis = start_vm.read(out, 32)

    class TraversalVM(type(start_vm)):
        def read(self, address, size):
            # Only traversal-owned scratch variables use the actual VM's RAM writes
            # in preference to the immutable .data view. Every byte must be written
            # by the unmodified entry; no initialized process state is substituted.
            if G0 <= address and address + size <= G1:
                if any(address + j not in self.mem for j in range(size)):
                    raise ValueError(f"uninitialized traversal word {address:08x}/{size}")
                return bytes(self.mem[address + j] for j in range(size))
            return super().read(address, size)

    def rd_rect(ordinal):
        row = rd[94 + 60 * ordinal:94 + 60 * (ordinal + 1)]
        if len(row) != 60:
            raise ValueError("truncated RD row")
        x, y, dx, dy = struct.unpack_from("<4i", row, 8)
        oracle = (x, y, x + dx, y + dy)
        v = factory()
        def setup(m):
            m.put(out, b"\xA5" * 0x44)
        # Straight-line rectangle field conversion from the authentic RD wire row;
        # start before the first rectangle read and stop before the following name copy.
        got, _ = v.run(row, entry=RD_RECT[0], stop_at=RD_RECT[1] + 2, allowed=RD_RECT,
                       abi={"r11": node + 8, "r12": out}, setup=setup, budget=100,
                       output_size=0x44)
        native = struct.unpack_from("<4i", got, 0x34)
        if native != oracle or got[:0x34] != b"\xA5" * 0x34:
            raise ValueError(f"stock RD rectangle mismatch for {ordinal}")
        return native

    def execute(label, rect, expected, cap=500):
        v = TraversalVM(start_vm.rom)
        v.base = start_vm.base
        guard = b"\xC1" * 8

        def setup(m):
            m.put(TABLE, directory)
            m.put(QUERY, struct.pack("<4i", *rect))
            m.put(DIRECTORY, struct.pack("<I", TABLE))
            m.put(ROOT_BOUNDS, basis)
            m.put(stack + 0x10, struct.pack("<6I", ROOT_BOUNDS, out, *TREE_CALLBACKS, cap))
            m.put(out + 2 * cap, guard)

        data, _ = v.run(b"", entry=TREE[0], allowed=TREE, allowed_extra=TREE_EXTRA,
                        abi={"r4": 2, "r5": DIRECTORY, "r6": n, "r7": QUERY},
                        setup=setup, budget=400000, output_size=2 * cap + len(guard))
        count = v.regs()["r0"]
        prefix_size = 2 * min(count, cap)
        emitted = tuple(v[0] for v in struct.iter_unpack("<H", data[:prefix_size]))
        if (preorder_hits(boxes, rect) != expected or count != len(expected)
                or emitted != expected[:cap] or data[-len(guard):] != guard):
            raise ValueError(f"stock tree or output capacity mismatch: {label}")
        return dict(control=label, capacity=cap, returned_count=count, emitted=emitted,
                    order_sha256=digest(data[:prefix_size]), guard_unchanged=True, steps=v.steps)

    trials = [execute(str(i), rd_rect(i), expected) for i, expected in cases]
    first, expected = cases[0]
    trials.append(execute(f"{first}_capacity_1", rd_rect(first), expected, cap=1))
    x = min(a for a, _, _, _ in boxes)
    y = min(b for _, b, _, _ in boxes)
    trials.append(execute("outside_original_extent", (x - 2, y - 2, x - 1, y - 1), ()))
    return dict(scope="isolated_original_rectangle_and_spatial_tree_no_file_provider",
                source_sha256={"MP0": mp0_sha, "RD": rd_sha},
                original_directory_count=n, mp0_leaf_steps=leaf_steps,
                world_initializer_steps=start_vm.steps, controls=trials,
                connection_to_provider="static only: 0x10008BC walks output ordinal array",
                release="NO_GO")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("modules", type=Path)
    p.add_argument("vm_source", type=Path)
    p.add_argument("db", type=Path)
    p.add_argument("--edition", choices=EDITIONS, default="bnl")
    args = p.parse_args()
    print(json.dumps(run(args.modules, args.vm_source, args.db, args.edition),
                     sort_keys=True, indent=2))

