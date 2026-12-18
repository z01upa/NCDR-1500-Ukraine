"""Replay pinned stock CDFS leaf bytes into pinned DEFLATE leaves.

The host explicitly supplies authentic raw sectors: no live FILESYS or provider.
"""
from argparse import ArgumentParser
from pathlib import Path
from struct import pack, unpack, unpack_from
import json
import sys

from physical_witness import StockISO, S, ROW, need, digest, decode_parcel

ROOT=Path(__file__).resolve().parent.parent
VM_PIN="9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"
ROM_PIN="ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
REC_PIN="90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b"

def vm_support(root, vm_dir, rom):
    recovery=root.parent/"geometry_breakthrough/module_recovery_v13"
    need(digest((recovery/"recover_modules.py").read_bytes())==REC_PIN,"bad ROM reader revision")
    need(digest((vm_dir/"s4_field_291.py").read_bytes())==VM_PIN,"bad VM revision")
    sys.path[:0]=[str(recovery),str(vm_dir),str(root/"h22_process"),str(root/"h21_process")]
    from recover_modules import Image, ce_blocks
    from s4_field_291 import VM, NODE, OUT, STACK
    from author_bitstream import unpack_zmember
    im=Image(rom)
    need(digest(im.b)==ROM_PIN,"wrong addressed image")
    candid=next(x for x in im.meta["rom_candidates"] if x["nummods"]==154)

    def sections(name,count):
        m=next(x for x in candid["modules"] if x["name"].lower()==name.lower())
        result=[]
        for i in range(count):
            vs,_,ps,dp,real,flags=unpack("<6I",im.read(m["o32_va"]+24*i,24))
            b=ce_blocks(im.read(dp,ps))[0] if flags&0x2000 else im.read(dp,min(ps,vs))
            need(0<len(b)<=vs,"wrong module section extent")
            result.append((real-0x2000000,b.ljust(vs,b"\0")))
        return result

    def clock_view(ss):
        class ReadOnly(VM):
            def put(self,addr,data):
                need(all(addr+len(data)<=base or addr>=base+len(raw)
                         for base,raw in ss),"write to mapped stock section")
                return super().put(addr,data)
            def read(self,addr,n):
                for base,raw in ss:
                    if base<=addr<=base+len(raw)-n:
                        return raw[addr-base:addr-base+n]
                return super().read(addr,n)
        def make():
            v=ReadOnly(ss[0][1])
            v.base=ss[0][0]
            return v
        return make

    cs=sections("cdfs.dll",3)
    need(cs[0][0]==0x871000 and digest(cs[0][1])==
         "b0587883ebb45028a9fc535a1d4caa1f9bc83c080b1771cd226e12d86929646d","wrong stock CDFS")
    native=sections("NavigationRem.dll",5)+sections("coredll.dll",4)
    return clock_view(cs),clock_view(native),unpack_zmember,NODE,OUT,STACK

def run(iso, root, vm_dir, rom):
    cdfs, engine, unpack_zmember, _, out, stack=vm_support(root,vm_dir,rom)
    with iso.open("rb") as f:
        disc=StockISO(f)
        mp0=disc.entries(disc.entries(disc.root)["DB"])["BNLZ.MP0"]
        _,start,total,*_=mp0
        pos, win, cnt=0x16000000,0x16100000,0x16200000

        def stock_copy(off,size,max_steps):
            def setup(v):
                v.put(pos,pack("<I",off))
                v.put(stack+0x44,pack("<I",size))
            v=cdfs()
            v.run(b"",entry=0x874422,stop_at=0x874446,
                  abi={"r13":pos,"r9":start},allowed=(0x874422,0x874444),setup=setup,budget=64)
            r=v.regs()
            lba,n,allocated=r["r10"],r["r9"],r["r8"]
            need((lba,n,allocated)==(start+off//S,(off+size)//S-off//S+1,n*S),
                "stock CDFS window disagrees")
            # Actual stock computed sector location; explicit host OS read supplies these bytes.
            raw=disc.read(lba*S,allocated)

            def copy_setup(v):
                v.put(win,raw)
                v.put(cnt,bytes(4))
                v.put(stack+0x14,pack("<I",win))
                v.put(stack+0x40,pack("<I",out))

            a=cdfs()
            payload,_=a.run(b"",entry=0x874490,stop_at=0x8744b8,
                 abi={"r4":off%S,"r5":off%S,"r6":total-(lba-start)*S,"r7":size,"r12":cnt},
                 setup=copy_setup,allowed=(0x874490,0x8744b6),budget=max_steps,output_size=size)
            consumed=unpack("<I",a.read(cnt,4))[0]
            need(consumed==size and payload==disc.file(mp0,off,size),"returned bytes disagree")
            return payload,dict(lba=lba,sector_count=n,first_sector_byte=off%S,file_offset=off,
                    byte_count=consumed,sha256=digest(payload),arithmetic_steps=v.steps,copy_steps=a.steps)

        ordinal=80
        at=114+ROW.size*ordinal
        descriptor,d=stock_copy(at,ROW.size,500)
        need((at%S)+ROW.size>S,"control is not two physical sectors")
        *_ ,off, logical, stored=ROW.unpack(descriptor)
        returned,w=stock_copy(off,stored,15_000_000)
        kind,oracle=decode_parcel(returned,logical)
        need(kind=="zlib","unexpected original block data")
        # Separate stock subprocedure invocations: host carries actual prior output, not live handles.
        native=unpack_zmember(engine,out,stack,returned,logical)
        need(native["output_sha256"]==digest(oracle) and native["packed_sha256"]==w["sha256"],
             "native DEFLATE leaf result disagrees")
        shifted,neg=stock_copy(off-1,stored,15_000_000)
        need(shifted!=returned,"lookalike wrong offset not detected")
        try:
            decode_parcel(shifted,logical)
        except (ValueError,__import__("zlib").error):
            neg["wrong_offset_rejected_by_host_zlib"]=True
        else:
            raise ValueError("wrong offset unexpectedly has same framing")
    return dict(ordinal=ordinal,descriptor=d,stored_payload=w,native_deflate=native,
         wrong_offset_control=neg,provider_read=False,registration=False,native_inflate_wrapper=False,
         scope="isolated authentic CDFS leaves -> host handoff -> authentic DEFLATE leaves",
         release="NO_GO")

if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("iso",type=Path)
    p.add_argument("vm",type=Path)
    p.add_argument("rom",type=Path)
    p.add_argument("--root",type=Path,default=ROOT)
    a=p.parse_args()
    print(json.dumps(run(a.iso,a.root,a.vm,a.rom),sort_keys=True,indent=2))
