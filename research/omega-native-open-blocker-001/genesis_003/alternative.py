#!/usr/bin/env python3
"""Offline CE 2.12 stock boot-worker and read-only ROM-file witnesses.

No handoff from the ROM leaf to W32A, no simulator-supplied kernel or device
results, and no external ROM sections, services or file effects. The second
isolated run of each prefix can consume only words actually initialized by
the unchanged ROMHDR routine in that same fresh laboratory trial.
"""
import argparse
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
from struct import pack, unpack_from
import runpy

PINS = {
    "image": "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906",
    "coverage": "e73f879b00b8ec4e042163075df0bc0c4304c32b28815e67b2f99ba775d28738",
    "decoder": "90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b",
    "vm": "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8",
    "gen2_rom_parser": "c9c848ae19182c95b5facd9eab70a4900cef238414143cb28c363b0770b58511",
    "gen2_sparse_reader": "fceeb53bf3798f4aa424b6449f86c3ce88bb2927fcb7c0fb622035bbe488d7ea",
}
HDR = 0x8d2f66cc
BASE = 0x8c1f0000
TABLE = 0x8c1f15dc
STACK_LO, STACK, STACK_HI = 0x00400000, 0x00409000, 0x0040a000


class Stop(Exception):
    pass


def hx(x):
    return f"0x{x:08X}"


def h(b):
    return sha256(b).hexdigest()


def need(test, message):
    if not test:
        raise ValueError(message)


def read_z(rd, addr, encoding):
    n = 2 if encoding == "utf-16le" else 1
    buf = bytearray()
    for i in range(261):
        row = rd(addr + n*i, n)
        if not any(row):
            return bytes(buf).decode(encoding)
        buf += row
    raise ValueError(f"unterminated pinned string at {hx(addr)}")


def sh_calls(ctx, body, addresses):
    def lit(pc, width=4):
        w = body.u(pc,2)
        if width == 4:
            need(w>>12 == 0xd, f"not PC-relative mov.l at {hx(pc)}")
            p = ((pc+4)&~3)+4*(w&255)
        else:
            need(w>>12 == 0x9, f"not PC-relative mov.w at {hx(pc)}")
            p = pc+4+2*(w&255)
        return body.u(p,width)
    rows = []
    for addr in addresses:
        raw = body.read(addr,2)
        ins, = ctx.disassemble(raw, base_address=addr, max_instructions=1).instructions
        row = dict(pc=hx(addr),op=ins.mnem,operands=ins.body)
        if ins.mnem in ("mov.l","mov.w") and ins.body.startswith("0x"):
            width = 4 if ins.mnem == "mov.l" else 2
            row.update(literal=hx(lit(addr,width=width)))
        rows.append(row)
    return rows,lit


class LinkBody:
    def __init__(self, mod):
        self.mod = mod

    def read(self, va, n):
        return self.mod.read(va-self.mod.link,n)

    def u(self, va, n=4):
        return int.from_bytes(self.read(va,n),"little")


def static_witness(rom, model, ctx, file_rows):
    co = model.mod("coredll.dll")
    cb = LinkBody(co)
    fb = LinkBody(model.mod("filesys.exe"))
    ex = {name: (ord_, addr) for ord_, (name, addr) in co.exp().items() if name}
    methods = {}
    for name in ("CreateEventW","CreateProcessW","SignalStarted","GetRomFileInfo","GetRomFileBytes",
                 "RegOpenKeyExW","RegEnumValueW","CreateThread"):
        o,a = ex[name]
        need((cb.u(a,2),cb.u(a+2,2),cb.u(a+4,2)) == (0x9001,0x402b,9), "unexpected COREDLL stub")
        selector = cb.u(a+6,2) | 0xffff0000
        slot, bit = divmod(0xfffffe01 - selector, 2)
        need(slot >= 0 and bit==0, "unexpected selector")
        group,method = divmod(slot,256)
        methods[name] = dict(export_ordinal=o, entry=hx(a), selector=hx(selector),
                             api_group=group, method=method,
                             nk_backend=hx(rom.u(TABLE+4*method)) if group==0 else None)
    # This public wrapper retains normal synchronization around the trap.
    o,a = ex["WaitForMultipleObjects"]
    offset=0x1fa8be6
    w=cb.u(offset,2)
    require_pool=offset+4+2*(w&255)
    selector = cb.u(require_pool,2) | 0xffff0000
    need((o,a,w>>8,cb.u(0x1fa8bee,2),selector)==(498,0x1fa8bcc,0x91,0x410b,0xfffffd8d),
         "wrong WaitForMultipleObjects wrapper")
    wait_slot=(0xfffffe01-selector)//2
    methods["WaitForMultipleObjects"]=dict(export_ordinal=o,entry=hx(a),selector=hx(selector),
        api_group=0,method=wait_slot,nk_backend=hx(rom.u(TABLE+4*wait_slot)))

    # Use exact narrow spans, address operands are read from original bytes.
    nk_addresses = [
        0x8c1fd900,0x8c1fd902,0x8c1fd904,0x8c1fd906,0x8c1fd908, # schedule worker
        0x8c1fce7e,0x8c1fce82,0x8c1fce86,0x8c1fce8c,0x8c1fce8e,0x8c1fce94,
        0x8c1fce98,0x8c1fce9c,0x8c1fceaa,0x8c1fceac,0x8c1fceae,
        0x8c1fceb0,0x8c1fceb2,0x8c1fceb4,0x8c1fceb6,0x8c1fceb8,0x8c1fceba,
        0x8c1fccbe,0x8c1fccc0,0x8c1fccc4,0x8c1fccc6,0x8c1fccc8,0x8c1fccca,
        0x8c1fcccc,0x8c1fccce,0x8c1fccd0,0x8c1fccd2,
        0x8c1fcf70,0x8c1fcf74,0x8c1fcf78,0x8c1fcf7e,0x8c1fd028,0x8c1fd030,
        0x8c1fd042,0x8c1fd044,0x8c1fd0b6,0x8c1fd0ba,
        0x8c20a91e,0x8c20a928,0x8c203132,0x8c203136,0x8c201c0c,0x8c201c0e,0x8c201c10,
    ]
    nk,nl = sh_calls(ctx,rom,nk_addresses)
    fl = [0x139ca,0x13a46,0x13a58,0x13a5c,0x13a5e,0x13a64,0x13a6a,0x13a70,
          0x13ab4,0x13aba,0x13abc,0x12156,0x12158,0x1215c,0x12160,0x12166,0x12168,
          0x12194,0x12196,0x1219a]
    fs,flit = sh_calls(ctx,fb,fl)
    common_event, coordination = nl(0x8c1fce82),nl(0x8c1fce86)
    need(common_event == nl(0x8c1fccce) and coordination == nl(0x8c1fccbe),"coordination mismatch")
    need(hx(nl(0x8c1fce98)) == methods["CreateProcessW"]["nk_backend"], "NK CreateProcessW link")
    need(hx(nl(0x8c1fce7e)) == methods["CreateEventW"]["nk_backend"], "NK CreateEventW link")
    need(hx(nl(0x8c1fceb0)) == methods["WaitForMultipleObjects"]["nk_backend"], "NK wait link")
    for name,at in (("RegOpenKeyExW",0x8c1fcf70),("RegEnumValueW",0x8c1fd028)):
        need(hx(nl(at,width=2)|0xffff0000)==methods[name]["selector"] and
             methods[name]["api_group"]==20,"later registry path not proven to route to W32A")
    fs_path=read_z(rom.read,nl(0x8c1fceaa),"utf-16le")
    patch_path=read_z(fb.read,flit(0x139e4),"utf-16le")
    need(fs_path=="filesys.exe" and patch_path=="\\Windows\\SystemPatchModule.exe", "startup path changed")
    need((fb.u(0x13a5c,2),fb.u(0x13a5e,2))==(0x2008,0x8903), "optional path failure branch")
    intended = patch_path.split("\\")[-1].casefold()
    need(intended not in model.headers and not any(x["name"].casefold()==intended for x in file_rows),
         "unexpected SystemPatchModule in immutable ROM")
    expected_file_apis = {"SignalStarted":0x13ab4, "GetRomFileInfo":0x12194, "GetRomFileBytes":0x12156,
                         "CreateProcessW":0x13a46}
    exact_iat=[]
    all_iat = {iat: (sym,bound) for dep,rows in fb.mod.modules() if dep=="coredll.dll" for sym,iat,bound in rows}
    for name,pc in expected_file_apis.items():
        thunk=flit(pc)
        iat=flit(thunk)
        need((fb.u(thunk+2,2),fb.u(thunk+4,2)) == (0x6002,0x402b), "indirect linker thunk changed")
        need(all_iat[iat] == ex[name], "imports not exact")
        exact_iat.append(dict(api=name,caller_literal_pc=hx(pc),thunk=hx(thunk),iat=hx(iat)))
    need(read_z(rom.read,nl(0x8c1fcf78),"utf-16le").casefold()=="init" and
         read_z(rom.read,nl(0x8c1fd042),"utf-16le")=="Launch" and
         read_z(rom.read,nl(0x8c1fd0b6),"utf-16le")=="Depend", "later registry phase differs")
    return dict(api_identity=methods,
                nk_create_thread_worker=hx(nl(0x8c1fd904)), nk_create_thread_helper=hx(nl(0x8c1fd900)),
                nk_first_filesys_argument=fs_path,
                nk_wait_one_event_after_filesys_call=hx(common_event),
                nk_signal_started0_uses_same_event=hx(common_event),
                nk_signal_state_gate=hx(coordination),
                nk_init_registry_after_wait=True,nk_init_registry_uses_w32a=True,
                nk_sections_traced=nk,filesys_sections_traced=fs,filesys_call_bindings=exact_iat,
                filesys_optional_process=dict(path=patch_path,in_rom_executable_table=False,
                    in_rom_file_table=False,failure_continues_past_wait=True),
                note="Static paths, not launched processes, signaled events or a restored GUI-free session.")


def file_table(model):
    start = HDR + 84 + 32*model.nmods
    rows = []
    for i in range(model.nfiles):
        at = start+28*i
        attr, tm0, tm1, size, csize, po, dat = unpack_from("<7I", model.read(at,28))
        rows.append(dict(index=i,name=read_z(model.read,po,"ascii"),attr=attr,time=[tm0,tm1],
                         size=size,csize=csize,rom_position=dat))
    return rows


def make_probe(vm, rom):
    class Probe(vm["VM"]):
        def __init__(self):
            super().__init__(b"")
            self.phase = "idle"
            self.stack_reserve = (STACK_LO,STACK_HI)
            self.output = (0,0)
            self.ram = ()
            self.stop = None
            self.trace = []
            self.rom_data_reads = 0

        def _prepare_run(self, row, entry, abi, setup, output_size):
            need(not row and setup is None and output_size==0, "unexpected host modifications")
            for n,v in {**abi, "r15":STACK,"PR":vm["SENTINEL"]}.items():
                self.set(self.ctx.registers[n],v)
            self.steps=0
            return entry

        def read(self,a,n):
            if rom.covered(a,n):
                if self.pc != a:
                    self.rom_data_reads += 1
                return rom.read(a,n)
            if all(a+i in self.mem for i in range(n)):
                return super().read(a,n)
            self.stop = dict(kind="unmapped_read",pc=hx(self.pc),address=hx(a),width=n)
            raise Stop("unmapped read")

        def put(self,a,data):
            spans=(self.stack_reserve,self.output,*self.ram)
            if any(lo <= a and a+len(data) <= hi for lo,hi in spans):
                if self.phase != "init" and any(lo<=a<a+len(data)<=hi for lo,hi in self.ram):
                    self.stop=dict(kind="non_scratch_write_refused",pc=hx(self.pc),address=hx(a),width=len(data))
                    raise Stop("non-scratch write")
                return super().put(a,data)
            self.stop=dict(kind="non_scratch_write_refused",pc=hx(self.pc),address=hx(a),width=len(data))
            raise Stop("non-scratch write")

    return Probe


def primer(Probe,rom):
    # The caller is isolated. Only this exact ROM-derived output extent may
    # seed the later isolated prefix. No startup return/path/context is supplied.
    need(rom.u(0x8c1f222c)==HDR,"pTOC")
    copy_count,ct = unpack_from("<2I",rom.read(HDR+0x20,8))
    src,dst,copied,total=unpack_from("<4I",rom.read(ct,16))
    need((copy_count,dst,copied,total)==(1,0x8d4f1c00,737,49124),"wrong ROMHDR copy")
    p=Probe()
    p.phase="init"
    extra=(0x8d4f1b30,0x8d4f1b34)
    p.ram=((dst,dst+total),extra)
    p.run(b"",entry=0x8c2048ec,abi={"r4":HDR},allowed=(0x8c2048ec,0x8c204954),
          allowed_extra=((0x8c2157e8,0x8c2159ae),(0x8c2159b0,0x8c215ad6)),
          budget=140000,output_size=0)
    out=p.read(dst,total)
    # Direct native-only materialization. Replay use is explicitly limited
    # to the ROM copy/clear/stores interval, *not* the kernel page extra word.
    need(h(out)=="8b771b431dcb6a25769bb2fdec43c2805a2448d97ea91c92c4f9c623bc318b1f",
         "native initializer outcome differs")
    return dst,out,p.steps


def run_case(Probe, rom, entry, args, spans, mark, state=None, caller_size=384):
    p=Probe()
    out = 0x00602000 if mark==0xA5 else 0x00605000
    p.output=(out-8,out+caller_size+8)
    p.phase="caller"
    p.put(out-8,bytes([mark])*(caller_size+16))
    if state is not None:
        dest,data,_=state
        p.phase="init"
        p.ram=((dest,dest+len(data)),)
        p.put(dest,data)
        p.phase="caller"
    else:
        p.ram=()
    args={k:(out if v=="OUT" else v) for k,v in args.items()}
    if "STACK16" in args:
        p.put(STACK+16,pack("<I",args.pop("STACK16")))
    before=bytes([mark])*(caller_size+16)
    try:
        p.run(b"",entry=entry,abi=args,allowed=spans[0],allowed_extra=spans[1:],
              budget=18000,output_size=0)
    except Stop:
        returned=None
    else:
        returned=p.regs()["r0"]
    result=p.read(out-8,caller_size+16)
    need(result[:8]==before[:8] and result[-8:]==before[-8:],"out-of-bounds output write")
    changed=sum(x!=y for x,y in zip(result,before))
    return dict(entry=hx(entry),return_value=returned,steps=p.steps,stop=p.stop,
                output_bytes_changed=changed,guard_bytes_unchanged=True,
                only_native_romhdr_ram_replayed=state is not None),result[8:-8],p.regs()


def experiment(rom,model,vm,ctx):
    rows=file_table(model)
    Probe=make_probe(vm,rom)
    state=primer(Probe,rom)
    stat=static_witness(rom,model,ctx,rows)
    boot=[]
    boot_span=((0x8c1fce64,0x8c1fce8e),(0x8c1fae84,0x8c1faea0),(0x8c201c04,0x8c201c10))
    for prepared in (None,state):
        trial, _, _=run_case(Probe,rom,0x8c1fce64,{},boot_span,0xA5,prepared)
        need(trial["return_value"] is None and trial["stop"] and trial["output_bytes_changed"]==0,
             "worker unexpectedly returned")
        boot.append(trial)
    not_mapped = ["0x8D4FA864","0x00005808"]
    need([t["stop"]["address"] for t in boot]==not_mapped,"unexpected bootstrap runtime cut")

    outcomes=[]
    info_spans=((0x8c20ab08,0x8c20ac68),(0x8c20a888,0x8c20a8ac))
    trials=[(2,i, (rows[i]["name"],rows[i]["attr"]|0x40, rows[i]["size"],rows[i]["time"])) for i in (0,4,109)]
    fs_name_p,fs_sz = rom.u(HDR+84+2*32+16),rom.u(HDR+84+2*32+12)
    fs_flags = (rom.u(HDR+84+2*32) | 0x2040) & 0xffffefff
    fs_time=[rom.u(HDR+84+2*32+i) for i in (4,8)]
    trials.extend(((1,2,(read_z(rom.read,fs_name_p,"ascii"),fs_flags,fs_sz,fs_time)),
                   (2,2,(rows[2]["name"],rows[2]["attr"]|0x40,rows[2]["size"],rows[2]["time"])),
                   (2,model.nfiles,None),(1,model.nmods,None)))
    for mark in (0xA5,0x5A):
        for kind,i,oracle in trials:
            trial, data, regs=run_case(Probe,rom,0x8c20ab08,dict(r4=kind,r5="OUT",r6=i),
                                 info_spans,mark)
            trial.update(mode=kind,ordinal=i,initial_fill=mark)
            if oracle is None:
                need(trial["return_value"]==0 and trial["output_bytes_changed"]==0,"out-of-range info")
            else:
                att,*times,high,sz,resv = unpack_from("<10I",data,0)
                name = read_z(lambda a,n:data[a:a+n],0x28,"utf-16le")
                observed=(name,att,sz,times[:2])
                need(observed==oracle and times==oracle[3]*3 and high==0 and resv==mark*0x01010101,
                     "native ROM info mismatch")
                end=0x28+2*(len(name)+1)
                need(data[end:]==bytes([mark])*(len(data)-end),"unexpected secondary output")
                trial.update(filename=name,attributes=hx(att),file_size=sz,
                             directory_descriptor_matches=True,name_offset=0x28)
            outcomes.append(trial)

    byte_span=((0x8c20a8b0,0x8c20aa38),(0x8c203100,0x8c203138),(0x8c201c04,0x8c201c10))
    byte_trials=[]
    for index in (0,4):
        row=rows[index]
        for req,offset in ((64,0),(64,row["size"]-11),(64,row["size"]),(64,row["size"]+1),(0,0)):
            for prepared in (None,state):
                trial,data,regs = run_case(Probe,rom,0x8c20a8b0,
                    dict(r4=2,r5=index,r6=offset,r7="OUT",STACK16=req),
                    byte_span,0xA5,prepared)
                trial.update(ordinal=index,filename=row["name"],file_offset=offset,requested=req)
                expected=max(0,min(row["size"]-offset,req))
                if expected:
                    need(trial["return_value"] is None and trial["stop"]["address"]==
                         ("0x8D4FA824" if prepared is None else "0x00005808") and
                         regs["r11"] == expected, "unexpected ROM byte positive cut/length")
                    trial["candidate_length_before_read"]=regs["r11"]
                else:
                    need(trial["return_value"]==0 and trial["stop"] is None,"incorrect EOF/empty negative")
                need(trial["output_bytes_changed"]==0, "data returned/modified unexpectedly")
                byte_trials.append(trial)
    host_oracles=[]
    for i in (0,4):
        row=rows[i]
        raw=rom.read(row["rom_position"],row["csize"])
        plain=model.expand(raw)[0] if row["csize"]!=row["size"] else raw
        need(len(plain)==row["size"],"original independent ROM byte extents")
        host_oracles.append(dict(path="\\Windows\\"+row["name"],ordinal=i,stored_count=len(raw),
             logical_count=len(plain),rom_row_attr=hx(row["attr"]),
             first64_sha256=h(plain[:64]),last11_sha256=h(plain[-11:]),full_sha256=h(plain),
             host_only=True))
    return dict(windows_ce_started=False,w32a_created_or_registered=False,
                live_rom_path_opened=False,file_handle_obtained=False,optical_bytes_received=False,
                released=False,status="NO_GO",input_pin=PINS,pypcode=version("pypcode"),
                rom_file_metadata=outcomes,rom_byte_backend_controls=byte_trials,nk_worker_controls=boot,
                reference_bytes_host_only=host_oracles,static=stat,
                romhdr_output=dict(reapplied_native_content_sha256=h(state[1]),written_bytes=len(state[1]),
                                   starting_at=hx(state[0]),steps=state[2],preserves_live_thread=False),
                note="Separate unmodified routine calls and passive static evidence only. No CPU dispatch, file instance, live handle, data, or process state supplied.")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for s in ("image","coverage","decoder","vm","gen2_rom_parser","gen2_sparse_reader"):
        p.add_argument(s,type=Path)
    a=p.parse_args()
    for k,v in vars(a).items():
        need(h(v.read_bytes())==PINS[k],f"wrong pinned {k}")
    need(version("pypcode")=="3.3.3","wrong pypcode release")
    import pypcode
    aimage=a.image.read_bytes()
    sparse=runpy.run_path(str(a.gen2_sparse_reader))["Sparse"](aimage,json.loads(a.coverage.read_text()))
    expand=runpy.run_path(str(a.decoder))["ce_blocks"]
    model=runpy.run_path(str(a.gen2_rom_parser))["ROM"](aimage,expand)
    vm=runpy.run_path(str(a.vm))
    print(json.dumps(experiment(sparse,model,vm,pypcode.Context("SuperH4:LE:32:default")),sort_keys=True,indent=2))

if __name__=="__main__":
    main()
