"""Stock NK state producers on pinned QEMU R2D, not an OEM cold boot.

A local QEMU GDB stub over stdio only observes registers/RAM and controls PC at
declared test entry points and debug breakpoints. It never writes a register
value, RAM byte, service result, interrupt, MMIO response or loaded code.
"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import select
import struct
import subprocess

from system_core_010 import BASE, ROM, checked_rom, digest, hx, oracle, pin, require

QEMU = "ed81093a5dd25410ee2afbeb39dd6ace2699752316879383835c2b5eb2afeecd"
ROMHDR_INIT = "8b771b431dcb6a25769bb2fdec43c2805a2448d97ea91c92c4f9c623bc318b1f"
HELPER = "766a3717b006381ac8101a306b69da77b374fe80edd0208b78ed9d1a6a9f5af9"
REG_NAMES = {**{f"r{i}": i for i in range(16)}, "pc":16,"pr":17,"gbr":18,
             "vbr":19,"sr":22,"ssr":41,"spc":42}
# Except for expected synchronous kernel calls observed separately, a control
# ends at the first unexpected exception or dependency. This fixture does not
# execute any of the listed OEM board operations or consume their responses.
EXCEPTIONS = (0x8c1f5280, 0x8c1f5580, 0x8c1f5680, 0x8c1f5780)
BOARD_GUARDS = (0x8c1f4960,0xac1f4960,0x8c1f4982,0xac1f4982,
                0x8c214108,0xac214108,0x8c1f4ccc,0xac1f4ccc)


class Debug:
    def __init__(self, q):
        self.q = q
        self.buf = b""
        self.entries = []

    def take(self, n):
        while len(self.buf) < n:
            require(select.select([self.q.stdout],[],[],12)[0],
                    "QEMU debug I/O timed out; never assume a completed phase")
            packet = os.read(self.q.stdout.fileno(),4096)
            require(packet, "QEMU debugger EOF")
            self.buf += packet
        v, self.buf = self.buf[:n], self.buf[n:]
        return v

    def req(self, command):
        b = command.encode("ascii")
        self.q.stdin.write(b"$"+b+b"#"+f"{sum(b)%256:02x}".encode("ascii"))
        self.q.stdin.flush()
        require(self.take(1) == b"+", "QEMU remote acknowledgement")
        require(self.take(1) == b"$", "QEMU remote response start")
        data = bytearray()
        while (c := self.take(1)) != b"#":
            require(len(data) < 0x1000, "oversized response")
            data.extend(c)
        require(int(self.take(2),16) == sum(data)%256, "QEMU remote checksum")
        self.q.stdin.write(b"+")
        self.q.stdin.flush()
        return data.decode("ascii")

    def regs(self):
        data = bytes.fromhex(self.req("g"))
        require(len(data) == 59*4, "pinned SH4 register layout")
        words = struct.unpack("<59I",data)
        return {name:words[index] for name,index in REG_NAMES.items()}

    def read(self, address, length):
        require(0 < length <= 0x20000, "readback size scope")
        out = bytearray()
        while len(out)<length:
            n = min(0x400,length-len(out))
            text = self.req(f"m{address+len(out):x},{n:x}")
            require(len(text) == 2*n,f"guest debug read unavailable at {hx(address+len(out))}")
            out.extend(bytes.fromhex(text))
        return bytes(out)

    def u(self,address):
        return int.from_bytes(self.read(address,4),"little")

    def advance(self, expected, *, start=None, extra=(), exceptional=EXCEPTIONS):
        before = self.regs()["pc"]
        targets = tuple(dict.fromkeys((expected,*extra,*exceptional,*BOARD_GUARDS)))
        for pc in targets:
            require(self.req(f"Z1,{pc:x},2") == "OK","hardware breakpoint")
        if start is not None:
            self.entries.append({"previous_pc":hx(before),"component_entry":hx(start)})
        status = self.req("c" if start is None else f"c{start:x}")
        require(status.startswith("T05"), "guest did not stop on controlled debugger boundary")
        regs = self.regs()
        for pc in targets:
            require(self.req(f"z1,{pc:x},2") == "OK","breakpoint removal")
        require(regs["pc"] in targets, "unexpected unpinned breakpoint or signal")
        return regs

    def to(self,expected,**kw):
        got=self.advance(expected,**kw)
        require(got["pc"] == expected,
                f"expected {hx(expected)}, stopped {hx(got['pc'])}, SPC {hx(got['spc'])}")
        return got


@contextlib.contextmanager
def session(qemu, data, image):
    # No BIOS/reset flash or media is installed. R2D SDRAM receives exactly
    # the pinned decoded image at its ROM physical address, never an overlay.
    # stdin/stdout control is local, with no TCP/Unix listener.
    cmd = [str(qemu),"-L",str(data),"-M","r2d","-S","-gdb","stdio",
        "-device",f"loader,file={image},addr=0xc1f0000,force-raw=on",
        "-nodefaults","-display","none","-serial","none","-monitor","none",
        "-nic","none","-no-reboot","-d","unimp,guest_errors"]
    p = subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        d = Debug(p)
        d.req("qSupported:hwbreak+")
        require(d.req("?").startswith("T05") and d.regs()["pc"] == 0xa0000000,
                "R2D not at distinct machine reset")
        yield d
    finally:
        if p.poll() is None:
            p.terminate()
        try:
            _, err = p.communicate(timeout=2)
        except subprocess.TimeoutExpired:
            p.kill()
            _, err = p.communicate()
        unknown = [s for s in err.decode("utf-8","replace").splitlines() if "terminating on signal" not in s]
        require(not unknown,"QEMU reported unavailable/guest-error access: "+str(unknown[:3]))


def record(regs,*names):
    return {n:hx(regs[n]) for n in ("pc",*names)}


def prepare(q,rom,*,omit=None):
    boot=q.to(0xac1f7640,start=0x8c1f51e0)
    require(boot["r8"]==0x8d4f1800 and boot["r9"]==0x8d4f18a0 and boot["r15"]==0xad4f17c4 and
            boot["vbr"]==0x8c1f5180 and digest(q.read(0x8d4f1c00,49124))==ROMHDR_INIT,
            "genuine pre-board prologue, RAM, and stack")
    out={"pinned_pre_board_boot_prefix":record(boot,"pr","r15","gbr","vbr","sr"),
         "actual_romhdr_data_sha256":ROMHDR_INIT}
    if omit=="none_enter_only":
        cut=q.to(0x8c1f3ee0)
        require(cut["r1"]==0xff000034 and q.u(0xff000010)==q.u(0x8d4fdbb4)==0,
                "verified MMUCR save then unknown PTEA read")
        out.update({"natural_platform_boundary":record(cut,"r1","r4","pr"),
                    "mmucr_saved_by_guest":hx(q.u(0x8d4fdbb4)),
                    "next_unexecuted":"PTEA read before board revision; not a supplied value"})
        return out
    if omit!="mmu":
        actual=q.to(0xac1f767c,start=0xac1f7656)
        devices=[q.u(a) for a in (0xff000000,0xff000004,0xff000008,0xff000010)]
        require(devices==[0x5800,0x0d4f194a,0x8d4f18a0,1] and
                digest(q.read(0x8d4f1b80,128))==HELPER and
                q.read(0x8d4f1b80,128)==rom.read(0x8c1f5980,128),
                "original MMU registers and stock copied kernel data helper")
        out["native_cpu_translation"]={"stop":record(actual,"pr","r15"),
            "PTEH_PTEL_TTB_MMUCR":[hx(n) for n in devices],
            "actual_kdata_helper_copy_bytes":128,"helper_sha256":HELPER}
    if omit!="layout":
        layout=q.to(0xac1f769c,start=0xac1f7696)
        values=[hx(q.u(a)) for a in range(0x8d4f9f60,0x8d4f9f6c,4)]
        require(values==[oracle(rom)[k] for k in
                ("space_record_start","space_record_end","space_record_aux")],
                "independent source formula vs R2D")
        out.update({"native_memory_layout":record(layout,"gbr"),"ram_space_record_words":values})
    arena=q.to(0x8c1f6f78,start=0x8c1f51f8 if omit=="layout" else None)
    pair=[hx(q.u(a)) for a in (0x8d4f8e84,0x8d4f8e8c)]
    want="0x00000000" if omit=="layout" else oracle(rom)["arena_cursor_top"]
    require(pair==[want,want],"different real arena outputs")
    out.update({"after_stock_arena":record(arena,"r15"),"cursor_and_limit":pair})
    return out


def advance_to_first_worker(q,rom):
    out=prepare(q,rom)
    proc=q.to(0x8c1f6f7e)
    static=q.u(0x8d4f1890)
    thread=q.u(0x8d4f1894)
    tid=q.u(0x8d4f1808)
    pid=q.u(0x8d4f180c)
    live_space=q.u(0x8d4f8e84)
    upper=q.u(0x8d4f8e8c)
    require(static==0x8d4fba40 and upper <= live_space <= thread < 0x8fffd000 and
            q.u(thread+0xc)==static and q.u(thread+0x3c)==tid and q.u(static+8)==pid and
            tid!=pid!=0 and tid!=0,
            "process and worker object IDs from native records, not debug inputs")
    out["native_startup_objects"]={"before_worker_start":record(proc,"r15"),"process_record":hx(static),
        "thread_record":hx(thread),"process_id":hx(pid),"thread_id":hx(tid),
        "allocated_from_real_arena":True,"allocator_cursor":hx(live_space),
        "thread_owns_native_process":True}
    new=q.to(0x8c1f520e)
    before=q.to(0x8c1f5448)
    after=q.to(0x8c1f544a)
    require(before["r14"]==thread and before["r6"]==0x8d4f1800 and before["r0"]==tid and
            after["r0"]==q.u(0x8d4f1808)==tid,
            "scheduler did not publish exact existing thread identity")
    worker=q.to(0x8c1fcb20)
    require(worker["spc"]==0x8c1fcb20 and worker["r15"]!=new["r15"] and
            worker["vbr"]==0x8c1f5180 and worker["sr"]==worker["ssr"],
            "original scheduler did not enter its prepared worker")
    out["actual_scheduler_dispatch"]={"worker_prepared":record(new,"r15"),
        "actual_store":record(before,"r0","r6","r14"),
        "after_store":record(after,"r0"),"actual_worker":record(worker,"r15","spc","sr"),
        "same_kernel_process_no_user_process_yet":True}
    q.to(0x8c1f7056)
    require(q.u(0x8d4fa828)==0,"lock was not fresh")
    lock=q.to(0x8c1f705e)
    lock_words=[q.u(a) for a in range(0x8d4fa820,0x8d4fa830,4)]
    require(lock_words[0:2]==[0,0] and lock_words[3]==0 and
            upper <= lock_words[2] < 0x8fffd000 and lock["r0"]==lock_words[2],"native lock object")
    b=q.to(0x8c201c10);a=q.to(0x8c201c12)
    require(b["r0"]==a["r0"]==0x5808 and b["r6"]!=tid and a["r6"]==tid,"guest TID consumer")
    out["genuine_lock_and_tid_consumer"]={"shared_rom_vm_lock":hx(0x8d4fa820),
        "after_native_constructor_words":[hx(n) for n in lock_words],
        "native_tid_read_before":record(b,"r0","r6","r4","pr"),
        "native_tid_read_after":record(a,"r0","r6"),
        "consumer_executed_guest_read_through_mmu":True,
        "not_a_w32h_handle_or_filesys_process":True}
    return out


def run(repo,decoded,qemu,data):
    rom,_=checked_rom(repo,decoded)
    pin(qemu,QEMU)
    v=subprocess.check_output([qemu,"--version"],text=True).splitlines()[0]
    require("10.0.13" in v,"QEMU version")
    debug_image=decoded.resolve()/"addressed_image.bin"
    with session(qemu,data,debug_image) as d:
        actual=advance_to_first_worker(d,rom)
        stop=d.to(0x8c1f5280)
        require(d.u(0xff000024)==0x180 and stop["spc"]==0xfffffd1f and stop["pr"]==0x8c208086,
                "expected actual synchronous CE dispatcher entry")
        actual["first_kernel_api_exception"]={"exception_code":hx(d.u(0xff000024)),
            "entry":record(stop,"spc","pr","vbr","sr","ssr"),
            "required_address_error":"0x000000e0","stock_dispatch_did_not_reach_success_path":True}
        actual["explicit_component_entries"]=d.entries
    negative={}
    for omit in ("none_enter_only","layout","mmu"):
        with session(qemu,data,debug_image) as d:
            result=prepare(d,rom,omit=omit)
            if omit=="mmu":
                cut=d.to(0x5b90)
                require(d.u(0xff000010)==0 and d.u(0x8d4f1808)==0,
                        "no-MMU omission unexpectedly obtained runtime context")
                result["stopped_before_untranslated_helper"] = record(cut,"pr","r4")
            result["explicit_component_entries"]=d.entries
            negative[omit]=result
    return {"schema":"omega010-qemu-core-v1","base_commit":BASE,"rom_sha256":ROM,
        "qemu_version":v,"qemu_sha256":QEMU,"scope":"detached initialized R2D kernel component, no OEM continuation",
        "new_guest_evidence":actual,"negative_controls":negative,"kernel_session_cold_oem":False,
        "w32a_registered":False,"actual_opened_file":False,"gates_passed":[],"release":"NO_GO"}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("repo","decoded","qemu","qemu_data"):p.add_argument(k,type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.repo,a.decoded,a.qemu,a.qemu_data),sort_keys=True,indent=2))
