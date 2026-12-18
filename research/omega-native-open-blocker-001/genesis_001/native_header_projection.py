"""Run exactly the OEM post-read MP0 text projection; never opens a provider."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

PINS={
 "7178":"63d88bde9d5af427e1d75d94ba0f1f9045669f0269431bac94ae34a26390115b",
 "7182":"394402c96fe874e07e2d8fa96514f71e3feb950c06d7f93d153c857b0757a456",
 "7183":"1c396b2b6f60fb894b9ba8e7aabc829aada76a5f85c0d0eff0b41e1148791b8b",
 "7184":"1e7d9036715acff77795ba0c8ce00de1301b10d4c74d819a0785e31f67f4d0c3",
 "7185":"028bec8ef47b3a2da41bb0e178c3216364111d09aaeff8779df914b5fcfa2471",
 "7186":"12eca83f2583b680efd514f42603ed66d8f1507fda329da568d9d53a33e4c0ef",
 "7187":"3f2a81d0a11fd14b343704388c864edba7d3f66e47081e1422603b97ffaf0f15",
 "7188":"01df5f1fa770a04d46a18b2bd6cc629e01bcba248d667baea95acc0c7b41e24d",
}
MODULES={
 (0xfd1000,"NavigationRem.dll",0):"91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9",
 (0x10d7000,"NavigationRem.dll",2):"f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3",
 (0x1fa1000,"coredll.dll",0):"9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f",
}
VM_SHA="9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"
ALLOWED=((0xff8868,0xff886e),(0x101f670,0x101f6b8),(0x1fcd0a4,0x1fcd102),(0x1fcd170,0x1fcd1a4))
SLOTS=(0,16,32,48,64)

def need(ok, why):
    if not ok:raise ValueError(why)

def pin(p,h):
    b=p.read_bytes()
    need(sha256(b).hexdigest()==h,"revision mismatch")
    return b

def run(rom, vm_dir, headers):
    pin(vm_dir/"s4_field_291.py",VM_SHA)
    sys.path.insert(0,str(vm_dir.resolve()))
    from s4_field_291 import VM,OUT,STACK
    parts={a:pin(rom/n/f"section_{i}.bin",h) for (a,n,i),h in MODULES.items()}
    class View(VM):
        def read(self,a,n):
            for addr,b in parts.items():
                if addr<=a<=addr+len(b)-n:return b[a-addr:a-addr+n]
            return super().read(a,n)
    def call(header,fill):
        v=View(parts[0xfd1000]);v.base=0xfd1000
        def setup(x):
            x.put(STACK+0x14,header[:94])
            x.put(OUT,bytes([fill])*96)
        out,_=v.run(header,entry=0x10125b4,stop_at=0x10125fa,allowed=(0x10125b4,0x10125f8),
            allowed_extra=ALLOWED,setup=setup,abi={"r8":OUT},budget=2000,output_size=96)
        return out,v.steps
    copied={}
    tail=[]
    textual=[]
    for region,want in sorted(PINS.items()):
        h=pin(headers/(region+".MP0.header"),want)
        lengths=[h[k:k+16].index(b"\0")+1 for k in SLOTS]
        for marker in (0xa5,0x5a):
            out,steps=call(h,marker)
            expected=b"".join(h[k:k+n]+bytes([marker])*(16-n) for k,n in zip(SLOTS,lengths,strict=True))
            need(out==expected+bytes([marker])*16,"prefix or unchanged tail mismatch")
        copied[region] = {"copied_bytes_including_nul_by_slot":dict(zip(SLOTS,lengths,strict=True)),
                          "padding_inherits_previous_object_bytes":True,"steps":steps}
        a=bytearray(h)
        changed=0
        for k,n in zip(SLOTS,lengths,strict=True):
            for j in range(k+n,k+16):
                a[j]^=0x5a;changed+=1
        need(changed>0 and call(bytes(a),0xa5)[0]==call(h,0xa5)[0],"post-NUL bytes affected output")
        tail.append({"region":region,"caller_bytes_changed":changed,"native_output_equal":True})
        # A bounded benign caller buffer changes a visible character well before
        # the already-present NUL. No file written; this is the text copy path.
        e=bytearray(h);e[48]=ord("X")
        out,_=call(h,0xa5); got,_=call(bytes(e),0xa5)
        need([i for i,(x,y) in enumerate(zip(out,got,strict=True)) if x!=y]==[48],"visible edition-byte witness")
        textual.append({"region":region,"caller_byte_changed":48,"native_object_changed_only_at":48})
    return {"originals":copied,"caller_post_nul_controls":tail,"caller_visible_text_controls":textual,
            "scope":"isolated post-read text copy through OEM strlen/memcpy; no provider, open, or identity acceptance",
            "start":"0x10125b4","stop_before":"0x10125fa","copy":"0x101f670",
            "full_16_byte_slot_copied_unconditionally":False,"release":"NO_GO"}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("rom","vm_dir","stock_headers"):p.add_argument(k,type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.rom,a.vm_dir,a.stock_headers),indent=2,sort_keys=True))

