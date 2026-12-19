"""Stock IOF/IL pure-reader controls on original records; no provider or UI."""
import argparse
from hashlib import sha256
from importlib.util import module_from_spec,spec_from_file_location
from io import BytesIO
import json
from pathlib import Path
from struct import unpack_from
import sys

from mf3_intersection_witness import need,canonical
from mf3_original_il_unique import stock_files

MODULES = {
    (0xfd1000, "NavigationRem.dll", "section_0.bin"):
        "91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9",
    (0x10d7000, "NavigationRem.dll", "section_2.bin"):
        "f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3",
    (0x1fa1000, "coredll.dll", "section_0.bin"):
        "9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f",
}
# H23 pinned NavigationRem O32 index 2: 22041 decoded + 475936 virtual zero-fill.
ROM_VIRTUAL_SIZES = {0x10d7000: 497977}
VM_PIN = "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"


def build_vm(vm_path, modules):
    need(sha256(vm_path.read_bytes()).hexdigest()==VM_PIN, "unreviewed SH-4 VM")
    spec=spec_from_file_location("mf3_pinned_sh4_vm",vm_path)
    m=module_from_spec(spec)
    spec.loader.exec_module(m)
    sec={}
    for (addr,mod,name),pin in MODULES.items():
        data=(modules/mod/name).read_bytes()
        need(sha256(data).hexdigest()==pin, "unreviewed stock section")
        sec[addr]=data.ljust(ROM_VIRTUAL_SIZES.get(addr,len(data)),b"\0")
    class Stock(m.VM):
        def read(self,a,n):
            for addr,b in sec.items():
                if addr<=a<=addr+len(b)-n:
                    # Preserve actual .data writes from the current SH-4 invocation.
                    return bytes(self.mem.get(a+i,x) for i,x in enumerate(b[a-addr:a-addr+n]))
            return super().read(a,n)
    def make():
        v=Stock(sec[0xfd1000])
        v.base=0xfd1000
        return v
    return make,m


def check_lists(iof, il, controls, factory, m):
    cases=[]
    for label,c in controls:
        owner,absent=c["owner_rd"],c["target_rd"]
        wire=iof[94+6*owner:100+6*owner]
        pointer,n=unpack_from("<IH",wire)
        need(pointer>=94 and n==c["owner_explicit_count"] and n>=2, "wrong original IOF row")
        v=factory()
        data,_=v.run(wire,entry=0x1001978,abi={"r4":m.NODE,"r5":m.OUT},
                     allowed=(0x1001978,0x1001a56),
                     allowed_extra=((0xff87d8,0xff87de),(0x1fa1000,0x1fe05d8)),budget=600)
        need(v.read(0x113f4d0,4)==bytes(4) and unpack_from("<III",data)==(0,n,pointer),
             "stock IOF did not return the authentic explicit span")
        io_steps=v.steps
        at=pointer
        projected=[]
        for j in range(n):
            t,key=unpack_from("<II",il,at)
            end=il.index(0,at+11)
            name=il[at+11:end]
            v=factory()
            data,_=v.run(il[at:at+60],entry=0x1002420,abi={"r4":m.OUT,"r5":m.NODE},
                         allowed=(0x1002404,0x10024dc), allowed_extra=(
                             (0xff8868,0xff886e),(0x101f670,0x101f6b8),
                             (0x1fcd0a4,0x1fcd102),(0x1fcd170,0x1fcd1a4)
                         ),budget=1500,output_size=60)
            need(unpack_from("<I",data)[0]==t and unpack_from("<I",data,56)[0]==key and
                 data[7:8+len(name)]==name+b"\0", "stock IL target, S4 or label disagrees")
            stride=v.regs()["r0"]
            need(stride==end+1-at,"stock cursor did not consume the actual IL extent")
            projected.append((t,key,stride,v.steps))
            at+=stride
        need(all(t!=absent for t,_,_,_ in projected) and len(set(x[0] for x in projected))==n,
             "counterexample not actually absent from original explicit span")
        cases.append(dict(scope=label,owner_rd=owner,omitted_target_rd=absent,
                          unique_candidate_s4=c["packed_s4"],native_explicit_count=n,
                          native_iof_instructions=io_steps,native_read_rows=len(projected),
                          native_il_instructions=sum(row[-1] for row in projected),
                          native_rows_sha256=sha256(canonical(projected)).hexdigest(),
                          native_span_bytes=at-pointer, omitted_anywhere_in_explicit_span=True))
    return cases


def run(iso, reading, modules, checkout):
    report=json.loads(reading.read_bytes())
    checkout=checkout.resolve()
    base=checkout/"research/omega-native-open-blocker-001"
    sys.path.insert(0,str(base/"map_factory_001"))
    sys.path.insert(0,str(checkout/"research/omega-writer-convergence/autonomous/modules"))
    import s5_endpoint_audit as stock
    from ncdr_mac.zip1 import read_index,iter_decoded_blocks
    tag,iso_sha,rs,hashes=stock_files(iso,stock)
    need((tag,iso_sha,hashes)==(report["disc"],report["iso_sha256"],report["stock_member_sha256"]),
         "original proof does not belong to the stock readback")
    strongest="strict_bilateral_S7_neither_RD_numeric_anywhere"
    controls=[]
    for scope in ("same_city_distinct_label_both_RD_boxes_two_nonboundary_arms",
                  "same_strict_scope_with_bilateral_S7_support",strongest):
        if scope in report["omitted_controls"] and report["omitted_controls"][scope] not in [
                v for _,v in controls]:
            controls.append((scope,report["omitted_controls"][scope]))
    need(bool(controls),"no supported stock control")
    def logical(blob):
        s=BytesIO(blob)
        return b"".join(b for _,b in iter_decoded_blocks(s,read_index(s,max_file_bytes=256<<20),
                                                         page_profile="native_equal_size_stored"))
    factory,m=build_vm(base/"one_road/s4_field_291.py",modules)
    return dict(schema="map-factory-003-original-il-unique-head-native-readers-v1",
                disc=tag, iso_sha256=iso_sha, units=check_lists(logical(rs["IOF"]),logical(rs["IL"]),
                    controls,factory,m),
                unchanged_native_readers=["0x1001978","0x1002420"], system_response_stubs=False,
                pinned_rom_virtual_zero_tail_bytes=475936,
                provider_started=False, native_menu_enumeration=False, route_generated=False,
                native_author_acceptance=False, release="NO_GO")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ["iso","source_receipt","rom_modules","checkout"]:
        p.add_argument(n,type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.iso,a.source_receipt,a.rom_modules,a.checkout),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
