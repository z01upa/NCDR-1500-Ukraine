#!/usr/bin/env python3
"""Execute read-only stock CE ROM helpers; never grant a filesystem/service gate.

Only caller name/output/stack and exact addressed ROM are mapped. No execution
hooks, thread/process state, device, PE relocation or filesystem implementation.
"""
import argparse
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import runpy
from struct import pack, unpack

MAP = 0x8C20AA68
COPY = 0x8C2157E8
CODEC = 0x8C20F2FC
PINS = {
    "image": "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906",
    "coverage": "e73f879b00b8ec4e042163075df0bc0c4304c32b28815e67b2f99ba775d28738",
    "decoder": "90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b",
    "vm": "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8",
    "gen2_rom_parser": "c9c848ae19182c95b5facd9eab70a4900cef238414143cb28c363b0770b58511",
    "gen2_sparse_reader": "fceeb53bf3798f4aa424b6449f86c3ce88bb2927fcb7c0fb622035bbe488d7ea",
    "gen3_predecessor": "9d748eeb37f07b339ec518683dfce3ee2bf5f3e14eeaae69109863e69a7b5a9a",
}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def h(data):
    return sha256(data).hexdigest()


def hx(n):
    return f"0x{n:08X}"


def literal(read, pc, width=4):
    word = int.from_bytes(read(pc, 2), "little")
    if width == 4:
        check(word >> 12 == 0xD, f"not a literal MOV.L at {hx(pc)}")
        at = ((pc+4) & ~3) + 4*(word & 255)
    else:
        check(word >> 12 == 9, f"not a literal MOV.W at {hx(pc)}")
        at = pc + 4 + 2*(word & 255)
    return int.from_bytes(read(at, width), "little")


def exact_selector(read, addr):
    check(read(addr, 6) == bytes.fromhex("01902B400900"), f"not exact 3-op API shim: {hx(addr)}")
    sel = 0xFFFF0000 | literal(read, addr, width=2)
    slot, rem = divmod(0xFFFFFE01-sel, 2)
    check(slot >= 0 and rem == 0, "unexpected API selector")
    cls, meth = divmod(slot, 256)
    return dict(address=hx(addr), selector=hx(sel), api_class=cls, method=meth)


def witnessed_api(sparse, model):
    core = model.mod("coredll.dll")
    fs = model.mod("filesys.exe")
    c = lambda pc, size: core.read(pc-core.link, size)
    f = lambda pc, size: fs.read(pc-fs.link, size)
    ex = {name: (ordinal, address) for ordinal, (name, address) in core.exp().items() if name}
    records = {}
    for name in ("MapUncompressedFileW", "CreateFileW", "ReadFile", "SetFilePointer", "CloseHandle", "GetRomFileBytes"):
        ordinal, address = ex[name]
        s = exact_selector(c, address)
        s["ordinal"] = ordinal
        records[name] = s
    check(records["MapUncompressedFileW"] == dict(address=hx(0x1FA8E64), selector=hx(0xFFFFFD39),
         api_class=0,method=100,ordinal=554), "map entry changed")
    check(sparse.u(0x8C1F15DC+4*100) == MAP, "wrong PRIMARY method 100")
    check(sparse.u(0x8C1F15DC+4*33) == 0x8C20A8B0, "wrong PRIMARY method 33")
    check(literal(sparse.read, 0x8C20A940) == COPY and sparse.u(0x8C20A944, 2) == 0x400B,
          "memcpy link to uncompressed GetRomFileBytes branch")
    check((records["CreateFileW"]["api_class"], records["CreateFileW"]["method"]) == (20,9), "W32A CreateFile slot")
    check((records["ReadFile"]["api_class"], records["ReadFile"]["method"]) == (7,2), "file ReadFile slot")
    check((records["SetFilePointer"]["api_class"], records["SetFilePointer"]["method"]) == (7,5),
          "file SetFilePointer slot")
    w32a = fs.u(0x1101C + 4*9)
    # Selector class 7 is not unique by itself: require object from local W32H in an authentic run.
    methods = {slot: fs.u(0x114B8 + 4*slot) for slot in (0, 2, 5)}
    check(w32a == 0x124E8 and methods == {0:0x1EEE4,2:0x1F948,5:0x1FDD4},
          "FILESYS method table slots differ")
    iat_core = {at:(symbol, target) for dep, rows in fs.modules() if dep=="coredll.dll"
                for symbol, at, target in rows}
    thunk = literal(f, 0x12156)
    iat = literal(f, thunk)
    check(fs.u(0x1215C,2)==0x400B and (fs.u(thunk+2,2),fs.u(thunk+4,2)) == (0x6002,0x402B)
          and iat_core[iat]==ex["GetRomFileBytes"], "FILESYS ROM backend does not reach method 33")
    check(literal(f,0x1262C)==0x1E734 and fs.u(0x1262E,2)==0x400B
          and literal(f,0x1E898)==0x1217C and fs.u(0x1E89E,2)==0x400B
          and fs.u(0x121BE,2)==0xE121 and fs.u(0x121C4,2)==0x8186
          and fs.u(0x121C8,2)==0x8187
          and literal(f,0x1EE5A)==0x2AE80 and fs.u(0x1EE5C,2)==0x400B,
          "FILESYS ROM lookup/handle path differs")
    handle_thunk=literal(f,0x1EE56)
    handle_iat=literal(f,handle_thunk)
    check((fs.u(handle_thunk+2,2),fs.u(handle_thunk+4,2)) == (0x6002,0x402B)
          and iat_core[handle_iat]==ex["CreateAPIHandle"],"not the stock CreateAPIHandle API")
    check(literal(f,0x1F978)==0x1F868 and fs.u(0x1F97A,2)==0x400B
          and fs.u(0x1F8B0,2)==0xE320 and fs.u(0x1F8B2,2)==0x2438
          and literal(f,0x1F8B6)==0x12140 and fs.u(0x1F8BE,2)==0x400B
          and fs.u(0x12160,2)==0x2902 and fs.u(0x12166,2)==0x2832 and fs.u(0x12168,2)==0xE001,
          "FILESYS ROM read dispatcher/count semantics differ")
    nk=sparse.read
    check(literal(nk,0x8C20B8FC)==CODEC and sparse.u(0x8C20B90E,2)==0x400B
          and literal(nk,0x8C20B8F4)==0x8C201C04 and literal(nk,0x8C20B8DA)==0x8C203100,
          "ROM codec dispatch/locking differs")
    return dict(
        coredll=records,
        primary_100_map_entry=hx(MAP),
        primary_33_rom_bytes_entry=hx(0x8C20A8B0),
        primary_33_raw_copy_call=hx(0x8C20A944),
        primary_33_raw_copy_target=hx(COPY),
        filesys_w32a_create_file_slot_9=hx(w32a),
        filesys_w32h_slots={str(slot):hx(address) for slot,address in methods.items()},
        filesys_rom_backend_callsite=hx(0x1215C),
        filesys_rom_backend_literal=hx(0x12156),
        filesys_rom_backend_iat=hx(iat),
        filesys_rom_backend_thunk=hx(thunk),
        filesys_local_open=hx(0x1E734),
        filesys_open_rom_lookup=hx(0x1217C),
        filesys_open_rom_flag=hx(0x21),
        filesys_open_rom_flag_write=hx(0x121C4),
        filesys_create_local_handle=dict(call=hx(0x1EE5C), class_handle_global=hx(0x2AE80),
                                        thunk=hx(handle_thunk), iat=hx(handle_iat)),
        filesys_local_read_body=hx(0x1F868),
        filesys_rom_read_test_flag=hx(0x20),
        filesys_rom_read_body=hx(0x12140),
        filesys_rom_read_return=dict(count_store=hx(0x12160), position_store=hx(0x12166),
                                     returns_true_even_if_count_is_zero=hx(0x12168)),
        rom_codec=dict(callee=hx(CODEC), caller_wrapper=hx(0x8C20B8C0),
                       callsite=hx(0x8C20B90E), caller_has_buffer_lock_and_synchronization=True),
    )


def experiments(sparse, model, vm, prev):
    class Stop(Exception):
        pass

    class Probe(vm["VM"]):
        def __init__(self, layout):
            super().__init__(b"")
            self.stack, self.name, self.out = layout
            self.read_only_spans = []
            self.output_spans = []
            self.writable_workspaces = []
            self.initializing = True
            self.cut = None
            self.phase = "setup"
            self.rom_bytes_read = {"map":0, "copy":0, "codec":0}
            self.written = set()

        def initialize(self, at, data):
            # Trusted test harness sets only private caller allocations, not any
            # firmware/system addresses or observed return values.
            check(self.initializing, "host write after running guest")
            check(0x00400000 <= at <= at+len(data) <= 0x00700000, "not caller storage")
            super().put(at, data)

        def _prepare_run(self, row, entry, abi, setup, output_size):
            check(not row and setup is None and output_size==0, "unexpected injected data")
            self.initializing = False
            self.steps=0
            self.reg.clear()
            self.unique.clear()
            for register, value in {**abi, "r15":self.stack, "PR":vm["SENTINEL"]}.items():
                self.set(self.ctx.registers[register], value)
            return entry

        def read(self, at, n):
            if sparse.covered(at,n):
                if self.phase in self.rom_bytes_read and at != self.pc:
                    self.rom_bytes_read[self.phase] += n
                return sparse.read(at,n)
            if self.phase=="codec" and any(lo < at+n and at < hi for lo,hi in self.output_spans):
                check(all(i in self.written for i in range(at,at+n)), "codec read unproduced output")
            if all(at+i in self.mem for i in range(n)):
                return super().read(at,n)
            self.cut = dict(kind="unmapped_read", pc=hx(self.pc), address=hx(at), width=n)
            raise Stop

        def put(self, at, data):
            end=at+len(data)
            spans=((self.stack-4096,self.stack+64), *self.output_spans, *self.writable_workspaces)
            if any(lo <= at and end <= hi for lo,hi in spans) and not any(
                 lo < end and at < hi for lo,hi in self.read_only_spans):
                check(not sparse.covered(at,len(data)), "attempt to write exact ROM")
                self.written.update(range(at,end))
                return super().put(at,data)
            self.cut = dict(kind="unpermitted_write",pc=hx(self.pc),address=hx(at),width=len(data))
            raise Stop

    cases = []
    rows = prev["file_table"](model)
    for layout, mark in (((0x00408000,0x00501000,0x00602000),0xA5),
                         ((0x00418000,0x00511002,0x00612001),0x5A)):
        for filename, idx, use_len, cut_pc in [
            ("LK841_17.fnt",4,True,None),
            ("AUDIO_26.mbp",14,False,None),
            ("EOL_MainPage.xml",206,True,None),
            ("wince.nls",0,True,0x8C20AAD4),
            ("lk841_17.fnt",None,True,0x8C20AAEC),
            ("\\Windows\\LK841_17.fnt",None,True,0x8C20AAEC),
        ]:
            p=Probe(layout)
            wide=(filename+"\0").encode("utf-16le")
            p.initialize(p.name,wide)
            p.read_only_spans.append((p.name,p.name+len(wide)))
            lengthp=(p.out+3)&~3
            orig=bytes([mark])*20
            p.initialize(lengthp-8,orig)
            p.output_spans.append((lengthp,lengthp+4))
            p.phase="map"
            try:
                p.run(b"",entry=MAP,abi={"r4":p.name,"r5":lengthp if use_len else 0},
                      allowed=(MAP,0x8C20AAFA),budget=24000,output_size=0)
            except Stop:
                ptr=None
            else:
                ptr=p.regs()["r0"]
            p.phase="verification"
            result=p.read(lengthp-8,len(orig))
            check(result[:8]==orig[:8] and result[-8:]==orig[-8:],"map size output overrun")
            row = rows[idx] if idx is not None else None
            case=dict(filename=filename, rom_file_ordinal=idx, wrote_optional_length=use_len and cut_pc is None,
                    returned_ROM_pointer=hx(ptr) if ptr is not None else None, steps=p.steps,
                    stock_lookup_rom_reads=p.rom_bytes_read["map"], first_unexecuted_dependency=p.cut,
                    caller_layout_fill=hx(mark))
            if cut_pc is not None:
                check(ptr is None and p.cut == dict(kind="unmapped_read",pc=hx(cut_pc),
                     address=hx(0x8D4F1894),width=4) and result==orig,"wrong missing-thread branch")
            else:
                check(row["size"]==row["csize"] and ptr==row["rom_position"] and p.cut is None, "bad stock ROM map")
                check(result[8:12] == (pack("<I",row["size"]) if use_len else orig[8:12]),
                     "wrong optional mapped length")
                case["rom_length_from_independent_table"]=row["size"]
                case["mapped_length_returned"]=unpack("<I",result[8:12])[0] if use_len else None
                case["copy"]=[]
                raw=model.read(row["rom_position"],row["size"])
                if raw:
                    # Calls made after the lookup against the genuine returned ROM address.
                    # This is standalone memcpy: no public FILESYS or GetRomFileBytes return.
                    for offset,n in [(0,64),(len(raw)-11,11),(0,len(raw))]:
                        dest=p.out+0x100
                        out=bytes([mark])*(n+16)
                        p.initializing=True
                        p.initialize(dest-8,out)
                        p.output_spans=[(dest,dest+n)]
                        p.phase="copy"
                        before=p.rom_bytes_read["copy"]
                        p.run(b"",entry=COPY,abi={"r4":dest,"r5":ptr+offset,"r6":n},
                              allowed=(COPY,0x8C2159AE),budget=54000,output_size=0)
                        p.phase="verification"
                        observed=p.read(dest-8,n+16)
                        check(observed[:8]==out[:8] and observed[-8:]==out[-8:] and
                              observed[8:-8]==raw[offset:offset+n] and p.regs()["r0"]==dest,
                              "stock copy differs from independently parsed ROM row")
                        check(p.rom_bytes_read["copy"]-before>=n,"not fetched from exact ROM")
                        case["copy"].append(dict(file_offset=offset,byte_count=n,steps=p.steps,
                                      outcome_sha256=h(observed[8:-8]),guard_bytes_unchanged=True))
            cases.append(case)
    compressed = []
    for layout, mark in (((0x00408000,0x00501000,0x00602000),0xA5),
                         ((0x00418000,0x00511002,0x00612001),0x5A)):
        for idx, offsets in ((0,(0,4096,131072,135168,1)), (1,(0,4096))):
            row = rows[idx]
            src, size = row["rom_position"], row["csize"]
            independent=model.expand(model.read(src,size))[0]
            check(len(independent)==row["size"], "wrong independent ROM decompression")
            for offset in offsets:
                p=Probe(layout)
                misaligned=offset%4096!=0
                count=min(len(independent)-offset,4096)
                orig=bytes([mark])*(count+16)
                p.initialize(p.out-8,orig)
                p.output_spans=[(p.out,p.out+count)]
                # No kernel RAM populated by the host. Only codec-owned fields'
                # genuine stores are permitted; reads of uninitialized RAM fail.
                p.writable_workspaces=[(0x8D4F3D40,0x8D4F3D6C),(0x8D4F8D6C,0x8D4F8D70)]
                p.initialize(p.stack+16,pack("<3I",offset,1,4096))
                p.phase="codec"
                p.run(b"",entry=CODEC,abi={"r4":src,"r5":size,"r6":p.out,"r7":count},
                      allowed=(CODEC,0x8C20F402),allowed_extra=((0x8C20EB10,0x8C20EB28),
                          (0x8C20EB30,0x8C20EB5A),(0x8C20EFA8,0x8C20F0F6),(0x8C20F2E0,0x8C20F2FA)),
                      budget=155000,output_size=0)
                p.phase="verification"
                out=p.read(p.out-8,count+16)
                expected=orig if misaligned else orig[:8]+independent[offset:offset+count]+orig[-8:]
                returned=0xFFFFFFFF if misaligned else count
                check(out==expected and p.regs()["r0"]==returned,
                      f"stock ROM codec mismatch: {row['name']} offset={offset} ret={p.regs()['r0']}")
                check(all(i in p.written for i in range(p.out,p.out+count)) != misaligned,
                      "unexpected unwritten or partially written output")
                check(p.read(0x8D4F8D6C,4)==pack("<I",12), "codec did not initialize 4096-byte bit shift")
                compressed.append(dict(rom_file_ordinal=idx,filename=row["name"],file_offset=offset,
                     requested_count=count,returned_count=None if misaligned else returned,
                     returned_raw=hx(returned), misaligned_offset_control=misaligned,
                     steps=p.steps, guard_bytes_unchanged=True, caller_layout_fill=hx(mark),
                     output_sha256=None if misaligned else h(out[8:-8]),
                     only_native_private_workspace_initialization=True))
    return cases, compressed


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in PINS:
        p.add_argument(key,type=Path)
    a=p.parse_args()
    for key,path in vars(a).items():
        check(h(path.read_bytes())==PINS[key],f"wrong pinned {key}")
    check(version("pypcode")=="3.3.3","wrong pypcode release")
    prev=runpy.run_path(str(a.gen3_predecessor))
    dense=a.image.read_bytes()
    sparse=runpy.run_path(str(a.gen2_sparse_reader))["Sparse"](dense,json.loads(a.coverage.read_text()))
    expand=runpy.run_path(str(a.decoder))["ce_blocks"]
    model=runpy.run_path(str(a.gen2_rom_parser))["ROM"](dense,expand)
    vm=runpy.run_path(str(a.vm))
    static=witnessed_api(sparse,model)
    cases, compressed=experiments(sparse,model,vm,prev)
    print(json.dumps(dict(pins=PINS,pypcode=version("pypcode"),api_witness=static,
        distinct_stock_ROM_mapping_copy_cases=cases, separate_stock_ROM_codec_cases=compressed,
        native_calls=len(cases)+sum(len(c.get("copy",())) for c in cases)+len(compressed),
        stock_sh4_ROM_mapping_and_copy_proved=True,public_W32A_dispatch_proved=False,ce_live_session_proved=False,
        stock_sh4_ROM_codec_leaf_proved=True,rom_codec_is_not_cdfs_or_map_DEFLATE=True,
        optical_media_used=False,kernel_or_device_results_supplied=False,file_handle_created=False,
        status="NO_GO"),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
