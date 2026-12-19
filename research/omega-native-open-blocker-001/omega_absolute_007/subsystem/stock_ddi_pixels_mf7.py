"""Pinned original software DDI raster and Q2 command stores, never Atlas pixels."""
from __future__ import annotations

from argparse import ArgumentParser
from collections import Counter
from dataclasses import dataclass, replace
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
from random import Random
import struct

BASE = "2875b66de35029b05fa3d7714e6a9797087bbc90"
STAGE = "research/omega-native-open-blocker-001"
VM_PIN = "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"
MODULES = {
    "ddi.dll": (0x961000, "4f7a30013b292ed999c4b3fbf04d4b23a225136d57a2446fc84e0e1f1a63cbec"),
    "gdisub.dll": (0x1C31000, "f480340714735f55e010dc677a6ce2ee92950a025b5b3f8ffe7c54c3c3ef6187"),
}
DDI_PICK = (0x96E00C, 0x96E114)
DDI_ALPHA = (0x96F5BC, 0x96F744)
DDI_MONO = (0x96F4EC, 0x96F5B8)
Q2_TAIL = (0x1C33B32, 0x1C33B70)
Q2_STOP = 0x1C33B72
P,D,M,R,PXY = (0x15000000 + i*0x100 for i in range(5))
MASK = 0x16000000
PIXELS = 0x11000100
COMMAND = 0x11010000
GENERIC_UNCALLED = 0x96B024
ALPHA_ROP = 0xAAF0


def note(x):
    return sha256(x).hexdigest()


def need(ok, why):
    if not ok:
        raise ValueError(why)


def canonical(v):
    return json.dumps(v, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def runtime(repo, modules, module):
    import pypcode
    need(pypcode.__version__ == "3.3.3", "wrong SH-4 interpreter dependency version")
    source = repo / STAGE / "one_road/s4_field_291.py"
    need(note(source.read_bytes()) == VM_PIN, "wrong pre-existing VM")
    spec = importlib.util.spec_from_file_location("mf7_pinned_graphics_vm", source)
    need(spec is not None and spec.loader is not None, "missing VM")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    base, pin = MODULES[module]
    rom = (modules / module / "section_0.bin").read_bytes()
    need(note(rom) == pin, "wrong original module section")

    class Observed(tool.VM):
        permitted = None
        def put(self, addr, data):
            need(not (addr < base+len(rom) and base < addr+len(data)), "original text is read-only")
            if self.permitted is not None and data:
                need(any(x <= addr and addr+len(data) <= y for x,y in self.permitted),
                     "unexpected native write address")
            super().put(addr, data)
    instance=Observed(rom)
    instance.base=base
    return instance, tool


def channels(x):
    return (x >> 11 & 31, x >> 5 & 63, x & 31)


def rgb565(r,g,b):
    return (r << 11) | (g << 5) | b


def mixed(nibble, fg, previous):
    """Independent reference in per-channel arithmetic, not ROM masks."""
    mode = (nibble + 1)//4
    if mode == 0:
        return previous
    if mode == 4:
        return fg
    chosen=[]
    for f,b in zip(channels(fg),channels(previous),strict=True):
        if mode == 1:
            k=f//4 + b//4 + b//2
        elif mode == 2:
            k=f//2 + b//2
        else:
            k=f//2 + f//4 + b//4
        chosen.append(k)
    return rgb565(*chosen)


def ideal_alpha(nibble, fg, previous):
    """A plausible, deliberately separate countermodel: linearly blend /15."""
    return rgb565(*(round((nibble*f+(15-nibble)*b)/15) for f,b in
                    zip(channels(fg),channels(previous),strict=True)))


@dataclass(frozen=True)
class Case:
    name: str
    width: int
    height: int
    sx: int
    sy: int
    dx: int
    dy: int
    pitch4: int
    pitch16: int
    color: int
    mask: bytes
    plane: bytes
    rop: int = ALPHA_ROP
    mode: int = 4
    mask_mode: int = 2
    flags: int = 0
    callbacks_present: bool = False

    def bounds(self):
        need(0 <= self.width <= 64 and 0 <= self.height <= 12 and
             0 <= min(self.sx,self.sy,self.dx,self.dy), "probe rectangle out of reviewed extent")
        need(self.sx+self.width <= 2*self.pitch4 and self.dx+self.width <= self.pitch16//2 and
             (self.sy+self.height)*self.pitch4 <= len(self.mask) and
             (self.dy+self.height)*self.pitch16 <= len(self.plane) and self.pitch16 % 2 == 0,
             "probe rectangle or buffer extent")

    def word(self, x,y):
        v=self.mask[(self.sy+y)*self.pitch4 + (self.sx+x)//2]
        return ((v >> (0 if (self.sx+x)&1 else 4)) & 15)


def stage(vm, sc):
    vm.put(D, struct.pack("<4I",0,PIXELS,sc.pitch16,sc.mode))
    vm.put(M, struct.pack("<4I",0,MASK,sc.pitch4,sc.mask_mode))
    vm.put(R, struct.pack("<4i",sc.dx,sc.dy,sc.dx+sc.width,sc.dy+sc.height))
    vm.put(PXY, struct.pack("<2i",sc.sx,sc.sy))
    data={0:GENERIC_UNCALLED, 4:D, 12:M, 20:R, 32:sc.color,
          36:sc.flags, 40:sc.rop, 44:PXY}
    if sc.callbacks_present:
        # A nonzero caller-supplied data selector marker triggers stock early
        # decline; it is never executed as or substituted for a callback.
        data[60]=PXY
    vm.put(P, struct.pack("<18I",*(data.get(4*x,0) for x in range(18))))
    vm.put(MASK,sc.mask)
    vm.put(PIXELS,sc.plane)


def select(vm, vm_tool, sc):
    vm.permitted=None
    def setup(w):
        stage(w,sc)
        w.permitted=((P,P+4),(vm_tool.STACK-0x100,vm_tool.STACK+0x40))
    vm.run(b"", entry=DDI_PICK[0], allowed=DDI_PICK, abi={"r4":P},
           setup=setup, output_size=0, budget=200)
    word,=struct.unpack("<I",vm.read(P,4))
    need(vm.regs()["r0"]==0 and vm.read(PIXELS,len(sc.plane))==sc.plane,
         "selector is not a drawing operation")
    return word,vm.steps


def alpha(vm, vm_tool, sc):
    sc.bounds()
    pick,ssteps=select(vm,vm_tool,sc)
    need(pick==DDI_ALPHA[0] and sc.mask_mode==2 and sc.mode==4 and sc.rop==ALPHA_ROP,
         "no supported 4BPP to 16BPP alpha callback")
    expected=bytearray(sc.plane)
    store_expect=[]
    phase=Counter()
    ideal_delta=0
    for y in range(sc.height):
        for x in range(sc.width):
            n=sc.word(x,y)
            phase[n]+=1
            at=(sc.dy+y)*sc.pitch16+2*(sc.dx+x)
            old,=struct.unpack_from("<H",sc.plane,at)
            new=mixed(n,sc.color,old)
            ideal_delta+=new!=ideal_alpha(n,sc.color,old)
            if n>=3:
                struct.pack_into("<H",expected,at,new)
                store_expect.append((at,2,new,old))
    events=[]
    vm.permitted=None
    def init(v):
        stage(v,sc)
        # The authentic selector result is the actual selected code address;
        # it is NOT treated as a GDI lifecycle result or a service handle.
        v.put(P,struct.pack("<I",pick))
        v.permitted=((PIXELS,PIXELS+len(sc.plane)),(vm_tool.STACK-0x100,vm_tool.STACK+0x40))
    def observe(e):
        if e["kind"]=="WRITE":
            events.append(e)
    vm.run(b"", entry=pick, allowed=DDI_ALPHA, abi={"r4":0,"r5":P}, setup=init,
           watch=((PIXELS,PIXELS+len(sc.plane),"pixel bytes"),),
           observer=observe, output_size=0, budget=64_000)
    out=vm.read(PIXELS,len(sc.plane))
    need(out==expected and vm.read(MASK,len(sc.mask))==sc.mask and vm.regs()["r0"]==0,
         "genuine raster pixels differ from independent reference")
    stores=[(e["addr"]-PIXELS,e["size"],e["value"],e["before"]) for e in events]
    need(stores==store_expect, "unexpected actual stock stores or guard overwrite")
    pixels_changed=sum(x!=y for (x,),(y,) in zip(struct.iter_unpack("<H",sc.plane),
                                                 struct.iter_unpack("<H",out),strict=True))
    return dict(name=sc.name,enter=hex(pick),selector_steps=ssteps,completed_stock_leaf=True,
         steps=vm.steps,width=sc.width,height=sc.height,mask_start=[sc.sx,sc.sy],
         pixel_start=[sc.dx,sc.dy],mask_pitch=sc.pitch4,pixel_pitch=sc.pitch16,
         nibble_histogram={str(k):phase[k] for k in range(16)},foreground565_hex=f"{sc.color:04x}",
         mask_sha256=note(sc.mask),pixels_before_sha256=note(sc.plane),pixels_after_sha256=note(out),
         bytes_match_independent_reference=True, actual_halfword_stores=len(stores),pixels_changed=pixels_changed,
         store_trace_sha256=note(canonical(stores)), unchanged_pixel_guards=True,
         stock_store_pcs=sorted({e["pc"] for e in events}), differs_from_linear_div15=ideal_delta)


def fixtures():
    rng=Random(0x96F5BC)
    def make(name,width,height,sx,sy,dx,dy,pattern,fg):
        p4=(sx+width+1)//2+3
        p16=2*(dx+width+4)
        mask=bytearray(rng.randrange(256) for _ in range(p4*(height+sy+2)))
        plane=bytearray(pack16 := struct.pack(f"<{p16*(height+dy+3)//2}H",
                            *(rng.randrange(65536) for _ in range(p16*(height+dy+3)//2))))
        for y in range(height):
            for x in range(width):
                m=(sy+y)*p4+(sx+x)//2
                bit=(0 if (sx+x)%2 else 4)
                mask[m]=(mask[m] & ~(15 << bit)) | (pattern(x,y) << bit)
        return Case(name,width,height,sx,sy,dx,dy,p4,p16,fg,bytes(mask),bytes(plane))
    yield make("all_16_bins_even_nonzero_xy",16,2,2,1,3,1,lambda x,y:x if y==0 else 15-x,0xF800)
    yield make("all_16_bins_odd_padded_rows",16,3,3,2,2,1,lambda x,y:(x+7*y)&15,0x07E0)
    yield make("fully_transparent_codes_0_1_2",12,3,1,1,6,4,lambda x,y:(x+y)%3,0x8410)
    yield make("fully_opaque_set",10,4,5,1,1,2,lambda x,y:15,0xA51B)
    yield make("zero_width",0,3,3,2,4,1,lambda x,y:0,0x15B9)
    yield make("zero_height",10,0,4,1,3,3,lambda x,y:0,0xAA63)
    for k in range(20):
        yield make(f"independent_padded_{k:02d}",1+rng.randrange(24),1+rng.randrange(5),
                 rng.randrange(9),rng.randrange(4),rng.randrange(7),rng.randrange(4),
                 lambda x,y:rng.randrange(16),rng.randrange(65536))


def negatives(vm, vm_tool, base_case):
    tests={
        "non_16bpp_destination":(replace(base_case,mode=3),GENERIC_UNCALLED),
        "clip_or_scale_flag_4":(replace(base_case,flags=4),GENERIC_UNCALLED),
        "clip_or_scale_flag_8":(replace(base_case,flags=8),GENERIC_UNCALLED),
        "callback_optional_field_present":(replace(base_case,callbacks_present=True),GENERIC_UNCALLED),
        "unknown_rop":(replace(base_case,rop=0x4242),GENERIC_UNCALLED),
        "brush_color_unspecified":(replace(base_case,color=0xFFFFFFFF),GENERIC_UNCALLED),
        "mono_mask_selects_different_leaf":(replace(base_case,mask_mode=0),DDI_MONO[0]),
    }
    out={}
    for name,(case,target) in tests.items():
        got,steps=select(vm,vm_tool,case)
        need(got==target,"negative DDI setup selected an unsupported leaf")
        out[name]=dict(selector_r0=0,selected_target=hex(got),selector_steps=steps,
                       pixel_writes=0, independently_declined_for_alpha=got!=DDI_ALPHA[0])
    return out


def command(vm, tool, points, repeat:bool, terminal:bool):
    """Execute only the Q2 command payload append, with no HDCHQ object."""
    need(2<=len(points)<=64 and all(type(x) is int and -32768<=x<=32767 for p in points for x in p),
         "point range outside bounded display-command profile")
    xy=b"".join(struct.pack("<2i",*p) for p in points)
    payload=list(points)
    if repeat:
        payload.append(points[0])
    independent=b"".join(struct.pack("<hh",*p) for p in payload) + (b"\x00\xD8" if terminal else b"")
    old=bytes([0xCC])*(len(independent)+14)
    events=[]
    vm.permitted=None
    def setup(v):
        v.put(COMMAND,old)
        v.permitted=((COMMAND,COMMAND+len(independent)),)
    vm.run(xy, entry=Q2_TAIL[0], allowed=Q2_TAIL, stop_at=Q2_STOP,
        abi={"r4":0,"r6":COMMAND,"r8":tool.NODE,"r9":len(points),"r10":int(terminal),"r11":int(repeat)},
        setup=setup, output_size=0, budget=1600,watch=((COMMAND,COMMAND+len(old),"command words"),),
        observer=lambda x: events.append(x) if x["kind"]=="WRITE" else None)
    needle=vm.read(COMMAND,len(old))
    need(needle==independent+old[len(independent):] and vm.regs()["r6"]==COMMAND+len(independent),
         "native point command or cursor differs")
    need([(x["addr"]-COMMAND,x["size"]) for x in events]==[(a,2) for a in range(0,len(independent),2)],
         "native command write coverage")
    return dict(command_payload_sha256=note(independent),screen_xy_sha256=note(xy),native_halfword_stores=len(events),
                arity=len(points),returned_stock_function=False,stop_before=hex(Q2_STOP),steps=vm.steps,
                terminal_word_expected=terminal,repeat_first_point=repeat, pixel_surface_written=False,
                command_cache_or_hardware_retired=False)


def run(repo,modules):
    vm,tool=runtime(repo,modules,"ddi.dll")
    f=list(fixtures())
    found=[alpha(vm,tool,k) for k in f]
    rejected=negatives(vm,tool,f[0])
    need(found[2]["actual_halfword_stores"]==found[4]["pixels_changed"]==found[5]["pixels_changed"]==0,
         "transparent/empty controls must not paint")
    need(sum(x["pixels_changed"] for x in found)>0, "no actual pixel change")
    q,w=runtime(repo,modules,"gdisub.dll")
    demos = {str(i)+str(int(t)):command(q,w,((23,-27),(17,44),(38,57)),bool(i),t)
             for i in (0,1) for t in (False,True)}
    return dict(schema="mf7-stock-ddi-raster-and-q2-append-v1",base_commit=BASE,
        artfacts=dict(rom_sections={k:d for k,(_,d) in MODULES.items()},vm_source_sha256=VM_PIN),
        alpha_tests=found,alpha_selector_negatives=rejected,gdisub_word_controls=demos,
        evidence=dict(real_stock_cpu_pixel_writes=True, own_caller_buffer=True,
          stock_alpha_only_no_font=True, authentic_gdi_surface=False,
          live_ce=False, native_atlas_frame=False, actual_q2_submit=False,
          software_rasterizer_used_as_atlas=False, fabricated_external_service=False,
          no_original_disk_or_firmware_writes=True), release="BLOCKER 001 / NO_GO")


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("repo",type=Path)
    p.add_argument("modules",type=Path)
    a=p.parse_args()
    print(canonical(run(**vars(a))).decode("ascii"))
