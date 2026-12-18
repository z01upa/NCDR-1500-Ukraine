"""Execute original FILESYS W32A preparation until the unavailable CE dispatch."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
import json
import struct
import sys

ROM_PIN = "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
RECOVERY_PIN = "90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b"
VM_PIN = "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"
FILESYS_PIN = "c86919a2925f1f687703cc255147371ec7ba3beb522555cbdd3346c6237b3187"
COREDLL_PIN = "9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f"
NK_PIN = "ff5d38464459792fda08ea3a7dc128316758823a90412abe13a7dcb0ddfefcf1"


def h(data):
    return sha256(data).hexdigest()


def need(ok, why):
    if not ok:
        raise ValueError(why)


def hx(n):
    return f"0x{n:08x}"


def run(rom, recovery, vm_dir):
    need(h((recovery / "recover_modules.py").read_bytes()) == RECOVERY_PIN, "module parser pin")
    need(h((vm_dir / "s4_field_291.py").read_bytes()) == VM_PIN, "interpreter pin")
    sys.path[:0] = [str(recovery), str(vm_dir)]
    from recover_modules import Image, ce_blocks
    from s4_field_291 import VM

    image = Image(rom)
    need(h(image.b) == ROM_PIN, "addressed image pin")
    meta = next(x for x in image.meta["rom_candidates"] if x["nummods"] == 154)
    mapped = {}
    for name in ("filesys.exe", "coredll.dll"):
        module = next(x for x in meta["modules"] if x["name"] == name)
        n, = struct.unpack("<H", image.read(module["e32_va"], 2))
        for i in range(n):
            vs, _, ps, ptr, addr, flags = struct.unpack("<6I", image.read(module["o32_va"]+24*i, 24))
            b = ce_blocks(image.read(ptr, ps))[0] if flags & 0x2000 else image.read(ptr,min(ps,vs))
            addr -= 0x2000000 if name == "coredll.dll" else 0
            need(addr not in mapped and len(b) <= vs, "overlapping relocation start or oversized section")
            mapped[addr] = b.ljust(vs, b"\0")
    need(h(mapped[0x11000]) == FILESYS_PIN and h(mapped[0x1FA1000]) == COREDLL_PIN, "section pin")
    for l, r in zip(sorted(mapped), sorted(mapped)[1:]):
        need(l + len(mapped[l]) <= r, "overlapping address ranges")

    def src(a,n):
        for b,d in mapped.items():
            if b <= a <= b + len(d) - n:
                return d[a-b:a-b+n]
        raise ValueError(f"unmapped pinned stock source {hx(a)}")

    def u(a,n=4):
        return int.from_bytes(src(a,n),"little")

    # Structural register path witness, without supplying a CreateAPISet return.
    need((u(0x1381c),u(0x13838),u(0x28A80),u(0x28A8C)) ==
         (0x28A78,0x28A84,0x2A0E4,0x2A0E8), "FILESYS thunks differ")
    need((u(0x2A0E4),u(0x2A0E8)) == (0x1FA8E8C,0x1FA9118), "COREDLL thunks differ")
    need(u(0x137AC,2)==0xE514 and u(0x1101c+9*4)==0x124E8, "API set index or open slot")
    register_token = int.from_bytes(src(0x1FA911E,2), "little", signed=True) % 2**32

    # Do not map/call NK as a replacement for exception delivery. Inspect
    # only exact NK text behind service pointers in the H17 table at rest.
    nk = next(x for x in meta["modules"] if x["name"] == "nk.exe")
    vs, _, ps, ptr, _, flags = struct.unpack("<6I", image.read(nk["o32_va"], 24))
    nk_bytes = ce_blocks(image.read(ptr, ps))[0] if flags & 0x2000 else image.read(ptr,min(ps,vs))
    need(h(nk_bytes) == NK_PIN, "NK section pin")

    def nk_word(va):
        return struct.unpack_from("<I",nk_bytes,va-0x11000)[0]

    p1 = 0x8c1e0000
    def routine(token):
        diff = 0xfffffe01 - token
        need(diff >= 0 and diff % 2 == 0, "not a kernel table token under pinned codec")
        slot = diff // 2
        base = nk_word(0x11824)-p1
        need(base == 0x115DC, "wrong NK table base")
        return slot, nk_word(base+4*slot)

    need(routine(0xfffffde7) == (13,0x8c21329c), "H17 known timer control")
    create_nk = routine(0xfffffdfd)
    caller_nk = routine(0xfffffd79)
    need((create_nk,caller_nk)==((2,0x8c1f92d4),(68,0x8c1fc518)), "unexpected NK targets")
    need(nk_word(0x1936C)==0x8c20e250 and nk_word(0x19370)==nk_word(0x1C548)==0x8d4f1800,
         "unexpected allocation/helper or live runtime-state literal")

    class ColdReadonly(VM):
        def read(self,a,n):
            for b,d in mapped.items():
                if b <= a <= b + len(d) - n:
                    return bytes(self.mem.get(a+i,x) for i,x in enumerate(d[a-b:a-b+n]))
            return super().read(a,n)

    def one(entry):
        vm = ColdReadonly(mapped[0x11000])
        vm.base = 0x11000
        try:
            vm.run(b"", entry=entry, allowed=(0x11000,0x298d8),
                   allowed_extra=((0x1fa1000,0x1fe05d0),), budget=100, output_size=0)
        except ValueError as exc:
            need(str(exc) == "external control transfer fffffdfd", f"unexpected stop: {exc}")
        else:
            raise ValueError("registration unexpectedly ran past unavailable dispatch")
        regs = vm.regs()
        need((regs["r4"],regs["r5"],regs["r6"],regs["r7"],regs["PR"],vm.pc)==
             (0x112B4,63,0x1101C,0x11118,0x137A2,0x1FA8E8E), "different actual CreateAPISet call")
        need(src(regs["r4"],5)==b"W32A\0", "wrong API tag")
        need(u(0x2F5BC)==0 and all(a not in vm.mem for a in range(0x2F5BC,0x2F5C0)),
             "unexpected API-set handle at stop")
        return dict(entry=hx(entry), steps=vm.steps, observed_create_api_tag="W32A",
                    method_count=regs["r5"], table_pointer=hx(regs["r6"]),
                    signatures_pointer=hx(regs["r7"]), last_stock_pc=hx(vm.pc),
                    dispatch_target=hx(regs["r0"]), continuation_if_returned=hx(regs["PR"]),
                    method_table_sha256=h(src(regs["r6"],regs["r5"]*4)),
                    signature_table_sha256=h(src(regs["r7"],regs["r5"]*4)),
                    kernel_call_returned=False, api_set_handle_written=False)

    cold = one(0x1378c)
    assembly_only = one(0x13794)
    need(cold["steps"]==16 and assembly_only["steps"]==12,"unexpected exact step count")
    return dict(scope="isolated FILESYS registration prefix / unexecuted CE dispatch",
                stock_rom_sha256=ROM_PIN, recovery_module_sha256=RECOVERY_PIN,
                interpreter_sha256=VM_PIN, observations=[cold,assembly_only],
                static_after_create=dict(register_invoke_site=hx(0x137B0), 
                    register_api_index=20, register_dispatch_token=hx(register_token),
                    open_method_slot=9, open_method_entry=hx(0x124E8)),
                static_nk_table=dict(
                    text_sha256=NK_PIN, table_p1=hx(nk_word(0x11824)),
                    create_api_slot=create_nk[0], create_api_backend_p1=hx(create_nk[1]),
                    create_first_helper_p1=hx(nk_word(0x1936C)),
                    caller_process_slot=caller_nk[0], caller_process_backend_p1=hx(caller_nk[1]),
                    both_backends_runtime_state_literal_p1=hx(nk_word(0x1C548)),
                    timer_known_slot=13, timer_known_backend_p1=hx(routine(0xfffffde7)[1]),
                    kernel_backend_executed=False),
                api_registered=False, live_context_created=False, media_mounted=False,
                no_hooks_or_fabricated_responses=True, release="NO_GO")


if __name__ == "__main__":
    p=ArgumentParser(description=__doc__)
    for k in ("recovered_rom","recovery_code","vm_directory"):
        p.add_argument(k,type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.recovered_rom,a.recovery_code,a.vm_directory),indent=2,sort_keys=True))
