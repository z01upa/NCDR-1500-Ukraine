"""Offline component replay of exact NK ROM-file metadata and CDFS media classifier.

No kernel exception delivery, scheduler, driver handle, device-I/O return, service
registration, filesystem invocation or addressable OEM runtime state is supplied.
"""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys

BASE_HEAD = "547ae45cc486e1aa4175e2dacd371287b5d22064"
REF_SHA = "4218763263bba92a61700b55546c581e7e7fd1286cb89245cf75505181a49553"
BNL_MATRIX = "975599100935b61a142c85af51626b000ab1e6e0faf7da4e0b62c291e23e851e"
ROM_SHA = "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
RECOVERY_SHA = "90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b"
VM_SHA = "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"
LIFECYCLE_SHA = "b8843cd0b354fa57417512409454134ddf9bb3668d8d45eff6e3a0cd55b8fe93"
ATAPI_SHA = "a52650c741db321e77d92e654d4542a52719c145b3879fae8b73174cc88a808d"
CDFS_SHA = "b0587883ebb45028a9fc535a1d4caa1f9bc83c080b1771cd226e12d86929646d"
OUT = 0x11000000
NK_TOC_LITERAL = 0x8c1f222c
NK_INFO = 0x8c20ab08
NK_BYTES = 0x8c20a8b0
PINNED_FILE = "LK841_17.fnt"
CDFS_ENTRY = 0x87368e
CDFS_BASE = 0x871000

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def require(ok, why):
    if not ok:
        raise ValueError(why)

def load_pin(path,pin):
    v=path.read_bytes()
    require(sha(v)==pin,f"wrong hash: {path.name}")
    return v

def u(b,a,n=4):
    require(0<=a<=len(b)-n,"unbacked offset")
    return int.from_bytes(b[a:a+n],"little")

def cdfs_contract(vm_type,stack,mods,bench):
    cdfs=load_pin(mods/"cdfs.dll/section_0.bin",CDFS_SHA)
    atapi=load_pin(mods/"atapi.dll/section_0.bin",ATAPI_SHA)
    # Confirm exact unmodified instructions from DeviceIoControl through stack
    # output +2 and the existing driver's three-byte handoff, no logger replay.
    c_anchors={0x873682:0x400b,0x873684:0x1f27,0x873686:0xd066,0x87368a:0x400b,
               0x87368e:0xe026,0x873690:0x04fc,0x873694:0xe207}
    a_anchors={0x928726:0x400b,0x92872a:0x2008,0x92873e:0x400b,0x928742:0x6291,
               0x928744:0x2c21,0x928746:0x8591,0x928748:0x80c2}
    for anchors,code,base in [(c_anchors,cdfs,CDFS_BASE),(a_anchors,atapi,0x921000)]:
        require(all(u(code,a-base,2)==op for a,op in anchors.items()),"OEM handoff anchor changed")
    labels={0:0x871330,1:0x871358,2:0x87139c,3:0x8713bc,4:0x871514,
            5:0x871404,6:0x871444,7:0x871464,0x71:0x8714ac}
    accepted={1,3,5,7}
    result={}
    for m in range(256):
        expected=0x8736dc if m in accepted else 0x8736ee
        v=vm_type(cdfs);v.base=CDFS_BASE
        v.run(b"",entry=CDFS_ENTRY,allowed=(CDFS_ENTRY,0x8736da),allowed_extra=((0x8736e6,0x8736ec),),
              abi={"r9":0},setup=lambda cpu:cpu.put(stack+38,bytes([m])),
              stop_at=expected,budget=32,output_size=0)
        require(v.regs()["r4"]==labels.get(m,0x871514),"wrong classifier branch label")
        result[m]={"classification":"data_branch_before_logger" if m in accepted else "no_data_branch",
                   "message_address":hex(v.regs()["r4"]),"stop_before_logging":hex(expected),"steps":v.steps}
    b07=bench["mode_controls"]
    observed=b07["page01_full"]["parsed"]["medium_type"]
    reject=b07["exact_stock_page00"]
    require(observed==0x70 and reject["result"]["bytes_received"]==0 and result[observed]["classification"]=="no_data_branch",
            "unexpected QEMU reference or classification")
    return {"all_classified":256,"two_independent_data_positive_codes":[1,5],
            "actual_data_branch_codes":sorted(accepted),
            "selected_cases":{hex(m):result[m] for m in [0,1,2,3,4,5,6,7,8,0x70,0x71,0x72,0xff]},
            "all_results_sha256":sha(json.dumps(result,sort_keys=True).encode()),
            "real_qemu_page01_medium_byte_as_offline_scalar":observed,
            "stock_exact_page00_actual_response_bytes":reject["result"]["bytes_received"],
            "stock_cdfs_consumes_response_byte_offset":2,
            "driver_copies_reply_prefix_bytes":3,
            "ioctl_bool_tested_before_scalar_read":False,
            "scope":"component branch only, never feeding reply into a live driver",
            "last_step_not_executed":"debug logging, then CloseHandle and potential PVD read",
            "device_io_or_cdfs_volume_opened":False,"pins":{"cdfs.dll":CDFS_SHA,"atapi.dll":ATAPI_SHA}}

def rom_contract(vm_type,abi_stack,image,lifecycle,toc,decode):
    module=lifecycle["Module"]
    f,co,nk=[module(image,toc,name,decode) for name in ("filesys.exe","coredll.dll","nk.exe")]
    coexp=co.exports()
    romhdr=toc["romhdr_va"]
    require(nk.u(NK_TOC_LITERAL)==romhdr==0x8d2f66cc,"stock embedded TOC pointer did not match actual ROM")
    nm,nf=int.from_bytes(image.read(romhdr+16,4),"little"),int.from_bytes(image.read(romhdr+48,4),"little")
    require((nm,nf)==(154,619),"TOC inventory changed")
    file_table=romhdr+84+32*nm
    idx=4
    ent=file_table+28*idx
    raw=image.read(ent,28)
    attr,low,high,n,stored,name,contents=struct.unpack("<7I",raw)
    bound_source=image.read(contents,n)
    require((attr,n,stored)==(7,6663,6663) and image.read(name,len(PINNED_FILE)+1)==PINNED_FILE.encode()+b"\0"
            and sha(bound_source[:64])==REF_SHA,"not the exact 006 control FILES entry")
    # Independent downstream audit: packed service/class plus kernel dispatch table distinction.
    for va,libname_ord,token,slot,backend in [(0x2a054,("GetRomFileInfo",575),0xfdc1,32,NK_INFO),
                                             (0x2a050,("GetRomFileBytes",576),0xfdbf,33,NK_BYTES)]:
        label,ordinal=libname_ord
        a=f.import_at(va,("coredll.dll",label,coexp[label]),f.u(va))
        require(coexp[label][0]==ordinal and co.u(a+6,2)==token and (0xfe01-token)//2==slot
                and nk.u(nk.start+0x5dc+4*slot)==backend,"COREDLL/NK edge changed")
    require(f.import_at(0x2a01c,("coredll.dll","CreateAPIHandle",coexp["CreateAPIHandle"]),
                        0x1fa9120)==0x1fa9120 and f.u(0x1eebc)==f.u(0x21744)==0x2ae80,
            "not the FILESYS W32H class")
    require(f.nul(0x1155c)=="W32H" and f.u(0x114b8+2*4)==0x1f948 and f.u(0x114b8+5*4)==0x1fdd4
            and f.u(0x114b8+4*4)==0x1fd10 and f.lit(0x1f8b6)==0x12140 and f.lit(0x12156)==0x288c8
            and f.lit(0x288c8)==0x2a050 and f.lit(0x12194)==0x288d4 and f.lit(0x288d4)==0x2a054,
            "bad W32H read/info maps")
    class ReadOnlyROM(vm_type):
        def put(self,address,data):
            require((OUT<=address<=OUT+300-len(data)) or
                    (abi_stack-0x100<=address<=abi_stack+0x40-len(data)) or
                    (address in (0x10000000,0x13000000) and len(data)<=12),
                    "write beyond caller-owned ABI/control memory")
            return super().put(address,data)
        def read(self,address,size):
            if self.base<=address<=self.base+len(self.rom)-size or all(address+j in self.mem for j in range(size)):
                return super().read(address,size)
            if image.base<=address and address+size<=image.meta["end"]:
                data=image.read(address,size)
                self.reads.append({"addr":address,"size":size,"value":int.from_bytes(data,"little")})
                return data
            return super().read(address,size)
    def call(entry,regs,allowed,extra=(),prepare=None,stop=None):
        v=ReadOnlyROM(nk.text);v.base=nk.start
        kw={} if stop is None else {"stop_at":stop}
        data,_=v.run(b"",entry=entry,abi=regs,allowed=allowed,allowed_extra=extra,
                    setup=prepare,output_size=300,budget=2400,**kw)
        return v,data

    # Only a plain metadata backend with a valid preexisting static TOC is run
    # to completion; this is not a W32A dispatch or normal system call entry.
    good,got=call(NK_INFO,{"r4":2,"r5":OUT,"r6":idx},(NK_INFO,0x8c20ac68),((0x8c20a888,0x8c20a8ac),))
    meta_expected=struct.pack("<I3Q2I",attr|64,(high<<32)|low,(high<<32)|low,
                              (high<<32)|low,0,n)+bytes(4)+(PINNED_FILE+"\0").encode("utf-16le")
    require(good.regs()["r0"]==1 and got==meta_expected.ljust(300,b"\0"),"native ROM metadata differs from TOC")
    bad,zero=call(NK_INFO,{"r4":2,"r5":OUT,"r6":nf},(NK_INFO,0x8c20ac68))
    require(bad.regs()["r0"]==0 and zero==bytes(300),"one-past FILES ordinal did not reject")
    # EOF/one-past controls use no process address or fake result. Positive
    # stops BEFORE user-buffer/critical-section services, even for plain files.
    prep=lambda count:lambda v:v.put(abi_stack+16,struct.pack("<I",count))
    def bytecase(ordinal,off,count,stop=None):
        return call(NK_BYTES,{"r4":2,"r5":ordinal,"r6":off,"r7":OUT},
                    (NK_BYTES,0x8c20aa36),prepare=prep(count),stop=stop)
    v,scratch=bytecase(idx,0,64,0x8c203100)
    require(scratch==bytes(300) and v.pc==0x8c20a928 and v.regs()["r4"]==OUT and v.regs()["r5"]==64,
            "positive range did not stop at actual map/probe service")
    tail,scratch=bytecase(idx,n-11,64,0x8c203100)
    require(scratch==bytes(300) and tail.pc==0x8c20a928 and tail.regs()["r5"]==11,
            "genuine ROM extent did not clamp tail request to 11")
    # Independently continue the genuine helper in a fresh VM. It reaches the
    # original kernel critical-section code, then an actual uncovered RAM read.
    cold=ReadOnlyROM(nk.text);cold.base=nk.start
    try:
        cold.run(b"",entry=NK_BYTES,abi={"r4":2,"r5":idx,"r6":0,"r7":OUT},
                 allowed=(NK_BYTES,0x8c20aa36),
                 allowed_extra=((0x8c203100,0x8c203140),(0x8c201c04,0x8c201c14)),
                 setup=prep(64),budget=2400,output_size=300)
    except ValueError as exc:
        require(str(exc)=="unmapped operand 8d4fa824/4 at 8c201c0e"
                and bytes(cold.mem[OUT+j] for j in range(300))==bytes(300),
                "unexpected cold RAM boundary in positive ROM-byte read")
    else:
        raise ValueError("kernel RAM unexpectedly available")
    eof,zero=bytecase(idx,n,64,0x8c20aa22)
    require(eof.pc==0x8c20a91a and zero==bytes(300),"end-of-range did not choose no-byte branch")
    oob,zero=bytecase(idx,n+1,64)
    require(oob.regs()["r0"]==0 and zero==bytes(300),"out-of-range offset did not reject")
    return {"rom_file":PINNED_FILE,"oracle_prefix_sha256":REF_SHA,"rom_files_ordinal":idx,"logical_size":n,
            "first_bytes_host_oracle_only":True,"read_via_nominal_fs_api":False,"file_handle_created":False,
            "actual_offline_nk_rom_metadata":{"returned":1,"logical_size":n,"attributes":attr|64,
                        "kernel_dispatch_table_index":32,"entry":hex(NK_INFO),"output_sha256":sha(got),
                        "metadata_output_bytes":len(got),"steps":good.steps},
            "actual_invalid_files_ordinal":{"index":nf,"returned":0,"output_unchanged":True,"steps":bad.steps},
            "isolated_data_backend":{"entry":hex(NK_BYTES),"kernel_dispatch_table_index":33,
                        "requested_bytes":64,"kernel_map_or_probe_call_not_executed":"0x8c203100",
                        "last_stopped_instruction":hex(v.pc),"no_bytes_written":True,"steps":v.steps,
                        "native_count_after_tail_clamp":tail.regs()["r5"],
                        "continued_positive_prefix":{"last_pc":hex(cold.pc),"steps":cold.steps,
                                                      "first_unavailable_ram":"0x8d4fa824",
                                                      "next_static_operand_current_tid":"0x5808"},
                        "eof_zero_remaining_before_shared_epilogue":hex(eof.pc),
                        "offset_past_eof_returned":0},
            "static_open_chain":{"w32a_open_method_9":"0x124e8","filesys_internal_open":"0x1e734",
                       "rom_metadata_wrapper":"0x1217c","filesys_rom_query_type":2,
                       "handle_builder_callsite":"0x1ee5c","global_w32h_api_handle":"0x2ae80",
                       "coredll_create_apihandle_ordinal":636,
                       "w32h_read_slot2":"0x1f948","w32h_seek_slot5":"0x1fdd4",
                       "w32h_size_slot4":"0x1fd10","not_hfsd_cdrom":True}}

def run(base,decoded,modules,qemu_receipt,skip_cdfs=False):
    from importlib.metadata import version
    import subprocess
    require(version("pypcode")=="3.3.3","not pinned SH-4 interpreter library")
    require(subprocess.check_output(["git","-C",str(base),"rev-parse","HEAD"],text=True).strip()==BASE_HEAD,
            "not exact base")
    r=base/"research/geometry_breakthrough/module_recovery_v13"
    d=base/"research/omega-native-open-blocker-001"
    vm=d/"one_road/s4_field_291.py"
    life=d/"genesis_002/filesys.lifecycle.py"
    load_pin(r/"recover_modules.py",RECOVERY_SHA);load_pin(vm,VM_SHA);load_pin(life,LIFECYCLE_SHA)
    lifecycle=runpy.run_path(str(life))
    sys.path.insert(0,str(r))
    try:
        from recover_modules import Image,ce_blocks
    finally:
        sys.path.pop(0)
    raw=Image(decoded)
    require(sha(raw.b)==ROM_SHA,"unknown ROM")
    toc=next(t for t in raw.meta["rom_candidates"] if t["nummods"]==154)
    s=runpy.run_path(str(vm))
    stock=rom_contract(s["VM"],s["STACK"],raw,lifecycle,toc,ce_blocks)
    output={"schema":"mf008-stock-storage-component-boundaries-v1","base":BASE_HEAD,
            "rom_sha256":ROM_SHA,"acceptance_group_a_passed":[],"w32a_registered":False,
            "live_w32a_file_open_read":False,"actual_cdfs_mount_or_provider":False,"rom":stock,"release":"NO_GO"}
    if not skip_cdfs:
        bench=json.loads(load_pin(qemu_receipt,BNL_MATRIX))
        output["cdfs"]=cdfs_contract(s["VM"],s["STACK"],modules,bench)
    return output

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("baseline","decoded","modules","qemu_bnl_receipt"):
        p.add_argument(n,type=Path)
    p.add_argument("--skip-cdfs",action="store_true")
    a=p.parse_args()
    out=run(a.baseline.resolve(),a.decoded,a.modules,a.qemu_bnl_receipt,a.skip_cdfs)
    print(json.dumps(out,indent=2,sort_keys=True))
