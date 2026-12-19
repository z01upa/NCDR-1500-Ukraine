#!/usr/bin/env python3
"""Passively bind stock NK entry, ROMHDR RAM copy, and pre-MMU board inputs.

Execute only the two pre-I/O entry prefixes and the independent ROMHDR RAM
initializer, stopping before any MMIO effect. Stock initializer outputs are
discarded after each run, not used to construct processes or seed the kernel.
No generated boot code, emulated device, OEM bytes in the receipt, or G1 pass.
"""
from argparse import ArgumentParser
from bisect import bisect_right
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
from struct import unpack_from
import sys

BASE = 0x8C1F0000
PINS = {
    "transport": "d5a626f03cd1ef945d699b17332d57acf8f7c6fd7bbe765fbbcc771e14d90847",
    "addressed": "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906",
    "coverage": "e73f879b00b8ec4e042163075df0bc0c4304c32b28815e67b2f99ba775d28738",
    "vm": "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8",
}
REG_NAMES = {0xFFC0000C:"WTCSR", 0xFFC00008:"WTCNT", 0xFF00001C:"CCR", 0xFFD80000:"TOCR",
             0xFF000010:"MMUCR", 0xFF000034:"PTEA", 0xFF00000C:"TEA", 0xFF000008:"TTB",
             0xFF000000:"PTEH"}
SCRATCH_START, SCRATCH_END = 0x00400C00, 0x00401000
hex8 = lambda n: f"0x{n:08X}"


def require(condition, message):
    if not condition:
        raise ValueError(message)


class Boundary(Exception):
    pass


class Sparse:
    def __init__(self, data, metadata):
        self.data = data
        self.lo = metadata["base"]
        self.hi = metadata["end"]
        require(self.lo == BASE and self.hi-self.lo == len(data), "ROM mapping")
        self.regions = metadata["regions"]
        self.starts = [x["start"] for x in self.regions]

    def covered(self, a, n):
        i = bisect_right(self.starts, a)-1
        return i >= 0 and self.regions[i]["present"] and a+n <= self.regions[i]["end"]

    def read(self, a, n, *, alias=True):
        # SH-4 P2 is the uncached alias of the same physical bytes as P1.
        o = a - 0x20000000 if alias and 0xA0000000 <= a < 0xC0000000 else a
        if not self.covered(o, n):
            raise Boundary(f"not_mapped_ROM:{hex8(a)}/{n}")
        return self.data[o-self.lo:o-self.lo+n]

    def u(self, a, n=4):
        return int.from_bytes(self.read(a, n), "little")


def make_vm_class(vm, rom):
    class Probe(vm.VM):
        def __init__(self, mode, *, alias=True, permitted=()):
            super().__init__(b"")
            self.mode = mode
            self.alias = alias
            self.permitted = permitted
            self.fetches = []
            self.cut = None

        def _prepare_run(self, row, entry, abi, setup, output_size):
            require(not row and not setup and not output_size, "no injected buffer/setup")
            self.steps = 0
            if self.mode == "copy":
                # Only a conventional isolated caller; no live CE stack/context.
                require(tuple(abi) == ("r4",), "unexpected ABI")
                for name, value in {**abi, "r15":SCRATCH_END, "PR":vm.SENTINEL}.items():
                    self.set(self.ctx.registers[name], value)
            else:
                require(not abi, "no entry registers injected")
            return entry

        def read(self, a, n):
            if n == 2 and self.pc == a:
                self.fetches.append(a)
            if BASE <= a < rom.hi or 0xA0000000 <= a < 0xC0000000:
                return rom.read(a, n, alias=self.alias)
            return super().read(a, n)

        def put(self, a, data):
            end = a+len(data)
            if self.mode == "copy" and any(start <= a and end <= stop for start,stop in self.permitted):
                return super().put(a, data)
            self.cut = dict(pc=hex8(self.pc), address=hex8(a), width=len(data))
            if a in REG_NAMES:
                self.cut.update(register=REG_NAMES[a], value=hex8(int.from_bytes(data,"little")))
            raise Boundary("write_not_performed")
    return Probe


def disasm(context, rom, lo, hi):
    # Decode only known instruction spans. Do not cross pools as if code.
    decoded = context.disassemble(rom.read(lo, hi-lo), base_address=lo).instructions
    require(sum(i.length for i in decoded) == hi-lo, "short instruction span")
    result = []
    for i in decoded:
        body = i.body.strip()
        item = dict(pc=hex8(i.addr.offset), op=i.mnem, operands=body)
        src = body.split(",", 1)[0]
        if i.mnem in ("mov.l", "mov.w") and src.startswith("0x"):
            size = 4 if i.mnem=="mov.l" else 2
            item["literal"] = hex8(rom.u(int(src,16), size))
        result.append(item)
    return result


def run(a):
    payload = {}
    for key, path in (("transport",a.nk),("addressed",a.image),("coverage",a.coverage),("vm",a.vm)):
        data = path.read_bytes()
        require(sha256(data).hexdigest()==PINS[key], f"wrong {key} revision")
        if key != "vm":
            payload[key] = data
    require(version("pypcode") == "3.3.3", "expected PyPcode 3.3.3")
    sys.path.insert(0,str(a.vm.resolve().parent))
    import s4_field_291 as vm
    require(Path(vm.__file__).resolve()==a.vm.resolve(), "unexpected VM module")
    import pypcode

    meta = json.loads(payload["coverage"])
    rom = Sparse(payload["addressed"], meta)
    outer = payload["transport"]
    # Terminal address is a candidate handoff, not evidence that loader used it.
    signature = outer.index(b"CE00FF\n")
    tr_base, tr_len = unpack_from("<2I", outer, signature+8)
    tag, hsum, dest, term_value, csum = unpack_from("<2sH3I", outer, len(outer)-16)
    require((tag,hsum,dest,csum)==(b"CE",sum(outer[-12:]),0,0)
            and (tr_base,tr_len)==(BASE,len(rom.data)), "transport data changed")
    require(term_value == BASE+4 and rom.u(BASE,2)==rom.u(BASE+2,2)==0x0009,
            "unexpected leading veneer")
    preamble_ident = outer[:signature].split(b"\x00",1)[0]
    filler = outer[len(preamble_ident)+1:signature]
    require(filler and set(filler)=={0xff}, "unexpected pre-signature bytes")

    Probe = make_vm_class(vm,rom)
    trials = []
    for pc, alias in ((BASE,True),(term_value,True),(term_value,False)):
        p=Probe("prefix",alias=alias)
        try:
            p.run(b"",entry=pc,allowed=(BASE,BASE+0x3d4c),
                  allowed_extra=((BASE+0x20003d54,BASE+0x20003d7e),),budget=40,output_size=0)
        except Boundary as exc:
            require(not p.mem,"unexpected memory changed in entry")
            row=dict(entry=hex8(pc),p2_alias=alias,steps=p.steps,cut=str(exc),
                     interpreter_dispatch_pc=[hex8(x) for x in p.fetches],mmio_write=p.cut,system_state_injected=False)
        else:
            raise ValueError("entry passed observational boundary")
        trials.append(row)
    t0,t1,t2=trials
    require(t0["interpreter_dispatch_pc"][2:]==t1["interpreter_dispatch_pc"] and t0["steps"]==t1["steps"]+2 and
            t0["mmio_write"]==t1["mmio_write"]==
            dict(pc="0xAC1F3D5E",address="0xFFC0000C",width=2,register="WTCSR",value="0x0000A500") and
            t2["mmio_write"] is None and t2["cut"]=="not_mapped_ROM:0xAC1F3D54/2",
            "prefix or anti-alias control differs")

    # Static continuation after the *actual* entry cut. No effects executed.
    context = pypcode.Context("SuperH4:LE:32:default")
    fixed = disasm(context,rom,0xAC1F3D54,0xAC1F3D80)
    writes = []
    regs = {}
    post_mmio_target = None
    widths = {"mov.b":1,"mov.w":2,"mov.l":4}
    for i in fixed:
        pc,op,body = i["pc"],i["op"],i["operands"]
        if "literal" in i:
            _,dst=body.split(",")
            regs[dst]=int(i["literal"],16)
        elif op=="mov" and body.startswith("#"):
            imm,dst=body.split(",")
            regs[dst]=int(imm[1:],0)
        elif op in widths:
            src,dst=body.split(",")
            require(dst.startswith("@r"),"unexpected store form")
            address=regs[dst[1:]]
            value=regs[src] & ((1<<(8*widths[op]))-1)
            writes.append({"pc":pc,"address":hex8(address),"width":widths[op],
                           "register":REG_NAMES[address],"value":hex8(value)})
        elif op=="or":
            src,dst=body.split(",")
            regs[dst]|=regs[src]
        elif op=="jmp":
            require(body.startswith("@"),"unexpected continuation form")
            post_mmio_target=regs[body[1:]]
        else:
            require(op in ("ldc","nop"),"new unsupported dependency in the static span")
    require([i["register"] for i in writes]==["WTCSR","WTCSR","WTCNT","CCR","TOCR"] and
            post_mmio_target==0xAC1F51E0,"peripheral prelude changed")

    startup = disasm(context,rom,0xAC1F51E0,0xAC1F5212)
    pre_board_and_mmu = disasm(context,rom,0xAC1F75F4,0xAC1F7638)
    pre_mmu = disasm(context,rom,0x8C1F7638,0x8C1F766C)
    map_routine = disasm(context,rom,0x8C1F560E,0x8C1F562C)
    board_inputs = disasm(context,rom,0x8C1F495C,0x8C1F499A)
    board_wrapper = disasm(context,rom,0x8C1F494C,0x8C1F495C)
    board_register_prelude = disasm(context,rom,0x8C1F3EC0,0x8C1F3EEA)
    external_byte_store = disasm(context,rom,0x8C1F4630,0x8C1F4636)
    romhdr = rom.u(0x8C1F222C)
    require(rom.u(BASE+0x44)==romhdr, "ROMHDR signature pointer differs")
    count, table = unpack_from("<2I",rom.read(romhdr+0x20,8))
    require(count==1, "changed copy table count")
    src, dst, copied, initialized = unpack_from("<4I",rom.read(table,16))
    immutable_source = rom.read(src,copied)
    pure_table_copy = immutable_source + bytes(initialized-copied)
    # The actual helper then publishes two words within the just-cleared tail.
    # Independent reconstruction derives their values from actual ROMHDR and
    # the routine's ROM literal, not from the VM output.
    expected = bytearray(pure_table_copy)
    post_tail = {rom.u(0x8C204958): rom.u(0x8C204964),
                 rom.u(0x8C20495C): rom.u(romhdr+0x1C)}
    for at, value in post_tail.items():
        require(dst+copied <= at <= dst+initialized-4, "changed post-clear word scope")
        expected[at-dst:at-dst+4] = value.to_bytes(4,"little")
    expected = bytes(expected)
    first_thread_word = 0x8D4F1808
    require(not dst <= first_thread_word < dst+initialized, "copy includes thread state unexpectedly")
    initial_sp = rom.u(0x8C1F5224)
    p2_mask = rom.u(0x8C1F521C)
    context_page = rom.u(0x8C1F76F0)
    ctx_init_count = rom.u(0x8C1F7700,2)

    # Run the unchanged copy-table consumer separately, with the exact NK
    # call argument derived above. No OS handle/state may leave this probe.
    writes_extra = [(context_page+0x330,context_page+0x334)]
    ranges=((SCRATCH_START,SCRATCH_END),(dst,dst+initialized),*writes_extra)
    p=Probe("copy",permitted=ranges)
    p.run(b"",entry=0x8C2048EC,abi={"r4":romhdr},
          allowed=(0x8C2048EC,0x8C204954),
          allowed_extra=((0x8C2157E8,0x8C2159AE),(0x8C2159B0,0x8C215AD6)),
          budget=140000,output_size=0)
    actual = p.read(dst,initialized)
    require(actual==expected, "stock initializer differs from expected copy + clear + two stores")
    require(actual!=pure_table_copy, "plain copy/clear unexpectedly reproduced post-clear state")
    mismatch = [hex8(dst+i) for i,(x,y) in enumerate(zip(actual,pure_table_copy)) if x!=y]
    require(len(mismatch)==4, "wrong copy/clear-only negative control")
    require(p.cut is None and all(first_thread_word+i not in p.mem for i in range(4)),
            "initializer touched current-thread word or MMIO")
    read8 = lambda addr: hex8(int.from_bytes(p.read(addr,4),"little"))
    copy_receipt = dict(
        module="nk.exe", entry=hex8(0x8C2048EC), romhdr=hex8(romhdr), table=hex8(table),
        table_rows=count, boot_caller_loaded_at=hex8(0x8C1F763E), caller_followed_in_this_probe=False,
        source=hex8(src), source_sha256=sha256(immutable_source).hexdigest(),
        destination=hex8(dst), copied_bytes=copied, initialized_bytes=initialized,
        zeroed_tail_bytes=initialized-copied, destination_end_exclusive=hex8(dst+initialized),
        expected_sha256=sha256(expected).hexdigest(), actual_sha256=sha256(actual).hexdigest(),
        copy_clear_without_followup_stores_matches=False, copy_clear_only_diff_bytes=mismatch,
        stores_after_zero_tail={hex8(k):hex8(v) for k,v in post_tail.items()},
        copied_prefix_nonzero_bytes=sum(bool(b) for b in immutable_source),
        api_directory_location=hex8(0x8D4F1D88),
        api_directory_word_after_copy=read8(0x8D4F1D88),
        steps=p.steps, accessed_native_ram_hardware=False, mmio_effects=False,
        globals_after_isolated_call={hex8(w):read8(w) for w in (context_page+0x330,0x8D4F9FA0,0x8D4F9F3C)},
        thread_identity_physical_alias=hex8(first_thread_word), thread_identity_written=False,
        caller_stack="isolated scratch only; discarded", live_ce_context=False,
    )
    return dict(
        input_sha256=PINS, pypcode=version("pypcode"),
        scope="stock pre-MMIO veneer and isolated ROMHDR copy; static rest, no boot or service return",
        transport=dict(header_offset=signature, wrapper_identity_bytes=len(preamble_ident),
                       wrapper_fill_0xff_bytes=len(filler), terminator_field=hex8(term_value),
                       oem_launcher_invocation_confirmed=False),
        entry_trials=trials,
        static_instructions=dict(early_entry_p2=fixed, init_caller_p2=startup,
                                 pre_board_and_mmu_p2=pre_board_and_mmu, pre_mmu_p1=pre_mmu, early_board_inputs_p1=board_inputs,
                                 board_wrapper_p1=board_wrapper,
                                 board_register_prelude_p1=board_register_prelude,
                                 external_byte_store_p1=external_byte_store,
                                 shared_page_tlb_p1=map_routine),
        static_pre_mmu=dict(
            mmio_write_intents_in_order=writes, mmio_effects_observed=False,
            next_pc=hex8(post_mmio_target), vbr_literal=hex8(rom.u(0x8C1F5228)),
            first_call_target_p2=hex8(rom.u(0x8C1F5220)|p2_mask),
            first_stack_p2=hex8(initial_sp|p2_mask),
            first_stack_store_p2=hex8((initial_sp|p2_mask)-4),
            first_stack_store_physical=hex8(((initial_sp|p2_mask)-4)&0x1fffffff),
            initial_context_page_alias=hex8(context_page),
            initial_context_page_size_requested=ctx_init_count,
            this_initial_context_clear_would_not_publish_thread_identity=True,
            board_requirements=[
                {"pc":"0x8C1F4960","uncached":"0xB2000000","physical":"0x12000000","width":1,
                 "stored_at":"0x8D4F1C18","projection":"(u8 & 0xE0) >> 5"},
                {"pc":"0x8C1F4982","uncached":"0xB9800000","physical":"0x19800000","width":2,
                 "stored_at":"0x8D4FDBA8","projection":"(u16 & 0xC000) >> 14"},
            ],
            board_and_tlb_sequence_executed=False,
        ),
        romhdr_initialization=copy_receipt, gate_1=False, proved_native_file_bytes=False,
    )


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    for name in ("nk","image","coverage","vm"):
        p.add_argument(name,type=Path)
    print(json.dumps(run(p.parse_args()), sort_keys=True, indent=2))
