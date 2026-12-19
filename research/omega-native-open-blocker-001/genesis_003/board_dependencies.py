#!/usr/bin/env python3
"""Replay stock RAM-only clock setup and attest timer, ATAPI, DDI and WAV bus contracts."""
import argparse
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path
import json
import runpy

PINS = {
    "image": "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906",
    "alternative": "c9c848ae19182c95b5facd9eab70a4900cef238414143cb28c363b0770b58511",
    "decoder": "90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b",
    "vm": "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8",
}
HX = lambda x: f"0x{x:08x}"
NEED_VERSION = "3.3.3"


def need(condition, note):
    if not condition:
        raise ValueError(note)


def run(a):
    inp = {k: getattr(a, k).resolve() for k in PINS}
    for k, p in inp.items():
        need(sha256(p.read_bytes()).hexdigest() == PINS[k], f"wrong {k} revision")
    need(version("pypcode") == NEED_VERSION, "wrong pypcode")
    import pypcode

    from_loader = runpy.run_path(str(inp["alternative"]))
    vm = runpy.run_path(str(inp["vm"]))
    rom = from_loader["ROM"](inp["image"].read_bytes(),
                             runpy.run_path(str(inp["decoder"]))["ce_blocks"])
    nk = rom.mod("nk.exe")
    code = rom.read(0x8C1F0000, 0x273C0)
    ctx = pypcode.Context("SuperH4:LE:32:default")
    atapi, ddi, wav = map(rom.mod, ("atapi.dll", "ddi.dll", "wavedev.dll"))
    sentinel = vm["SENTINEL"]
    stack = 0x10011000
    irq_base, vector_base = 0x8D4F1C5C, 0x8D4F1C1C

    class Isolated(vm["VM"]):
        def __init__(self):
            super().__init__(code)
            self.base = 0x8C1F0000
            self.stores = []
        def put(self, addr, data):
            if 0x10010000 <= addr <= stack-len(data):
                return super().put(addr,data)
            need(len(data)==4 and (addr in
                 (0x8D4FDB60,0x8D4FDB64,0x8D4FDB68,0x8D4FDB6C,0x8D4FDB98,0x8D4FDBA0,0x8D4FDBA4)
                 or irq_base<=addr<=irq_base+0xC0), f"refuse non-RAM write {HX(addr)}")
            self.stores.append(dict(pc=HX(self.pc),addr=HX(addr),value=int.from_bytes(data,"little")))
            return super().put(addr,data)
        def _prepare_run(self,row,entry,abi,setup,output_size):
            need(not row and not setup and not output_size, "no injected buffer")
            need(not abi or entry==0x8C1F7704 and set(abi)=={"r4","r5"}, "only callback arguments")
            self.reg.clear()
            self.steps=0
            for name,value in {"PR":sentinel,"r15":stack,**(abi or {})}.items():
                self.set(self.ctx.registers[name],value)
            return entry

    def stock(p, entry, last, *, stop=sentinel, extra=(), abi=None):
        i=len(p.stores)
        p.run(b"",entry=entry,stop_at=stop,allowed=(entry,last),allowed_extra=extra,
              budget=1500,output_size=0,abi=abi)
        return dict(entry=HX(entry),stop=HX(stop),steps=p.steps,stores=p.stores[i:],r0=p.regs()["r0"])

    def calc(p):
        return stock(p,0x8C2131A8,0x8C2131E8,stop=0x8C2131E8,
                     extra=((0x8C1F4E78,0x8C1F4F16),(0x8C1F50A8,0x8C1F513A)))

    p = Isolated()
    defaults = stock(p,0x8C214754,0x8C214772)
    calc_out = calc(p)
    observed = {int(s["addr"],16):s["value"] for s in p.stores}
    clock = observed[0x8D4FDB68]
    cycles = observed[0x8D4FDBA0]
    scale = observed[0x8D4FDBA4]
    need((clock,cycles,scale)==(81_000_000,(clock>>4)//100,((1000<<16)//(clock>>4))+(((1000<<16)%(clock>>4))>=0x01F40000)),
         "stock clock arithmetic disagreement")
    try:
        calc(Isolated())
    except ValueError as exc:
        need("unmapped operand 8d4fdb68/4" in str(exc),"not missing stock clock input")
        no_defaults = str(exc)
    else:
        raise ValueError("calculation ran without stock clock input")

    def literal(m,pc):
        w=m.u(pc,2)
        need(w>>12==0xD,"not a PC-relative long load")
        return m.u(((pc+4)&~3)+4*(w&255))
    def instruction(m,pc):
        b=m.read(pc-m.link,2)
        x=ctx.disassemble(b,pc).instructions[0]
        ans=dict(pc=HX(pc),op=x.mnem,operands=x.body)
        if int.from_bytes(b,"little")>>12==0xD:
            ans.update(literal=HX(literal(m,pc)))
        return ans
    def ins(m, addrs):
        return [instruction(m,x) for x in addrs]
    def text(m,pc):
        return from_loader["read_z"](m.read, pc-m.link, "utf-16le").strip()
    def import_chain(m,site,thunk,iat,ordinal,name):
        rows=dict(m.modules())["coredll.dll"]
        lab,va=rom.mod("coredll.dll").exp()[ordinal]
        need((ordinal,iat,va) in rows and lab==name and literal(m,site)==thunk
             and literal(m,thunk)==iat and m.u(thunk+2,2)==0x6002
             and m.u(thunk+4,2)==0x402B,"import chain "+name)
        return dict(name=name,load=HX(site),indirect_thunk=HX(thunk),iat=HX(iat),bound_target=HX(va))

    cbs={}
    args={"display":(0x8C2141DC,0x8C2141E8,0x8C214E64),
          "atapi":(0x8C214226,0x8C21422A,0x8C215032),
          "wav":(0x8C214236,0x8C21423A,0x8C21531C)}
    for k,(callback_pc,slot_pc,result_pc) in args.items():
        w=nk.u(slot_pc,2); ret=nk.u(result_pc,2)
        need(w>>8==0xE4 and ret>>8==0xE0,"incompatible callback decoding")
        index=w&255; callback=literal(nk,callback_pc)
        dst=irq_base+4*index
        proof=stock(Isolated(),0x8C1F7704,0x8C1F7714,abi={"r4":index,"r5":callback})
        need(proof["r0"]==1 and proof["stores"]==[
            dict(pc="0x8c1f7710",addr=HX(dst),value=callback)],"unexpected IRQ slot write")
        cbs[k]=dict(observed_write=proof,event_key_in_vector_table=HX((dst-vector_base)*8),
                    static_oem_return_code=HX(ret&255),callback_pointer_literal=HX(callback_pc),
                    source_index=HX(slot_pc),oem_callback=HX(callback))
    out=stock(Isolated(),0x8C1F7704,0x8C1F7714,abi={"r4":0x31,"r5":0x8C215024})
    need(out["r0"]==0 and not out["stores"],"out of range write")
    tmuslot=literal(nk,0x8C213222)+0x40
    need(tmuslot==vector_base+(0x400>>3) and literal(nk,0x8C213224)==0x8C214E10,"TMU0 index")
    need((literal(nk,0x8C214110),literal(nk,0x8C1F7690),literal(nk,0x8C1F5206))
         ==(0x8D4F1C18,0x8C214108,0x8C1F6F34) and "OEMInit()" in text(nk,0x8C1F3150),"OEMInit")
    need(text(nk,0x8C1F2070).lower()=="filesys.exe","FILESYS launch string")
    need(literal(atapi,0x92667E)==0xB4000000 and literal(atapi,0x9266E2)==0xB6000000,"ATAPI bases")
    need(literal(ddi,0x9622B0)==0xA5000000 and literal(ddi,0x9622D8)==0xA4000000,"DDI bases")
    need([literal(wav,pc) for pc in (0x9425B8,0x9425D8,0x942600)]==
         [0xA8000000,0xA9000000,0xB1800000],"WAV bases")
    need(atapi.u(0x929804,2)==atapi.u(0x929896,2)==0xE418 and ddi.u(0x962370,2)==0xE411
         and wav.u(0x947090,1)==0x1F,"driver IDs")
    return dict(
        scope="stock local RAM writes only; all OEM MMIO, interrupts, initialization order and device I/O are static",
        input_sha256=PINS, pypcode=NEED_VERSION,
        oem_path=ins(nk,(0x8C1F51F4,0x8C1F51F6,0x8C1F7690,0x8C1F7692,0x8C1F5206,0x8C1F520A,
                         0x8C214128,0x8C214188,0x8C214198,0x8C2141A0,0x8C2141A2,0x8C2141A6,
                         0x8C2141A8,0x8C2141AC,0x8C2141AE,0x8C2141B8,0x8C2141BC,
                         0x8C201A28,0x8C1FCC0A,0x8C1FD904,0x8C1FCEAA,0x8C1FCEAC)),
        oem_string=text(nk,0x8C1F3150),
        clock_ram_only=dict(defaults=defaults, calculation=calc_out,missing_input_control=no_defaults,
                            firmware_clock_hypothesis_hz=clock,ticks_per_period=cycles,scale=scale,
                            reload=cycles-1,period_us_if_81mhz=cycles*16*1_000_000//clock,
                            period_us_if_60mhz=cycles*16*1_000_000//60_000_000),
        timer_static=dict(irq_entry_from_vbr="0x8c1f5780",event_offset_from_ff000000="0x28",
                          tmu0_event="0x400",tmu0_slot=HX(tmuslot),tmu_handler="0x8c214e10",
                          setup=ins(nk,(0x8C2131F0,0x8C2131F2,0x8C2131FC,0x8C2131FE,0x8C213206,0x8C21320C,
                                        0x8C213210,0x8C213220,0x8C213222,0x8C213224,0x8C213226,0x8C213232,
                                        0x8C21323E,0x8C213242,0x8C213244,0x8C213246,0x8C213250,
                                        0x8C215398,0x8C21539C,0x8C2153A0)),
                          dispatch=ins(nk,range(0x8C1F5780,0x8C1F5792,2)),
                          handler=ins(nk,range(0x8C214E10,0x8C214E34,2)),
                          clock_read=ins(nk,(0x8C21329C,0x8C21329E,0x8C2132A6,0x8C2132A8,0x8C2132B8,0x8C2132BC,0x8C2132C0))),
        peripheral_irq_slot_controls=cbs,out_of_range_slot_control=out,
        optical_static=dict(hook_string=text(nk,0x8C1F32F8),enable_string=text(nk,0x8C1F33B0),
                            disable_string=text(nk,0x8C1F352C),
                            ioctl=ins(nk,(0x8C215024,0x8C21502A,0x8C21502C,0x8C215032,
                                          0x8C214384,0x8C214386,0x8C2143D6,0x8C2143DC,0x8C2143E6,
                                          0x8C214520,0x8C214560,0x8C214566,0x8C21456E,
                                          0x8C214638,0x8C214692,0x8C214698,0x8C2146A2)),
                            driver_calls=[import_chain(atapi,0x9297FA,0x92A154,0x92B078,627,"InterruptInitialize"),
                                          import_chain(atapi,0x929892,0x92A160,0x92B07C,628,"InterruptDone"),
                                          import_chain(atapi,0x926880,0x92A070,0x92B018,560,"VirtualCopy")],
                            driver=ins(atapi,(0x92667E,0x9266E2,0x926888,0x92688A,0x926B3C,0x926B40,
                                              0x929802,0x929804,0x929826,0x929894,0x929896)),
                            command_p2="0xb4000000",control_p2="0xb6000000",mask_p2="0xb2800000"),
        graphics_static=dict(irq_call=import_chain(ddi,0x96237A,0x969B2C,0x971014,627,"InterruptInitialize"),
                             relevant=ins(ddi,(0x9622B0,0x9622B4,0x9622D8,0x9622DA,0x9622DE,
                                               0x962370,0x96237E,0x962380)),
                             objects=[text(ddi,0x961124),text(ddi,0x961154)]),
        audio_static=dict(irq_call=import_chain(wav,0x944EDA,0x945F48,0x947050,627,"InterruptInitialize"),
                          relevant=ins(wav,(0x9425B8,0x9425BC,0x9425D8,0x9425DC,0x942600,
                                            0x942604,0x944ED4,0x944EE2,0x944EE4)),
                          initial_irq_low_byte=wav.u(0x947090,1)),
        oem_startup_observed=False,irq_delivered=False,peripheral_response_injected=False,
        native_w32a_created=False,mp0_bytes_read=False,release="NO_GO",
    )

if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    for k in PINS:
        cli.add_argument(k,type=Path)
    print(json.dumps(run(cli.parse_args()),indent=2,sort_keys=True))
