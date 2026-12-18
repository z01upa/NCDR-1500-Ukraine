"""Run unchanged NaviDB's post-read mode-write block, never a file-open."""
import argparse
from hashlib import sha256,file_digest
import importlib.util
import json
from pathlib import Path
import struct
from resource_paths import PINS, BLK, directory, directory_record, at, need, parse_zone

TEXT_BASE=0x11B1000
DATA_BASE=0x11C7000
TAB=0x11C72C4
ENTRY=0x11B9D9C
SUCCESS_EXIT=0x11B9EAA
SHORT_EXIT=0x11B9E94
SLOTS=(28,3,20,19,0,22,21,23,24,26)
REL=(29,4,21,20,1,23,22,24,25,27)
TYPE=("ABC","CTY","CT","CL","RD","RT","RL","IL","IOF","PDX")
TEXT_HASH="26bc4d4cbc30118e1a5d671231ecd2b562f72f3b796ed5841b7d1ee3e5692d8d"
DATA_HASH="7b41b3db19934fe90aef289611a2f898e21ede8da4203e0075a66729cb62556c"
VM_HASH="9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"

def pinned(path,want):
    b=path.read_bytes()
    need(sha256(b).hexdigest()==want,"unexpected pinned artifact")
    return b

def load(vmfile,rom):
    pinned(vmfile,VM_HASH)
    spec=importlib.util.spec_from_file_location("pinned_genesis_vm",vmfile)
    vm=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vm)
    text=pinned(rom/"NaviDB.dll"/"section_0.bin",TEXT_HASH)
    data=pinned(rom/"NaviDB.dll"/"section_2.bin",DATA_HASH)
    class Native(vm.VM):
        def read(self,a,n):
            if all(a+i in self.mem for i in range(n)):
                return super().read(a,n)
            if DATA_BASE<=a and a+n<=DATA_BASE+len(data):
                return data[a-DATA_BASE:a-DATA_BASE+n]
            return super().read(a,n)
    return ((lambda: Native(text)), vm, data)

def trial(factory,vm,zone,initial,need_writes,exit_pc,prior=None):
    v=factory();v.base=TEXT_BASE
    actual_prefix=next(i for i,b in enumerate(zone) if not 0x41<=b<=0x7a)
    events=[]
    def args(m):
        m.put(vm.STACK+0x1c,struct.pack("<I",len(zone)))
        if prior is not None:
            m.put(TAB,prior)  # exact memory bytes carried from a preceding stock positive run
    v.run(zone,entry=ENTRY,allowed=(ENTRY,SUCCESS_EXIT-2),stop_at=exit_pc,abi={"r14":vm.NODE,"r9":actual_prefix},
          setup=args,budget=150,output_size=0,watch=((TAB,TAB+80,"mode-table"),),observer=events.append)
    written=[(e["addr"],e["value"],e["pc"]) for e in events if e["kind"]=="WRITE"]
    mode=tuple(struct.unpack_from("<I",v.read(TAB+8*i,4))[0] for i in range(10))
    extensions=[v.read(TAB+8*i+4,4).split(b"\0",1)[0].decode("ascii").upper() for i in range(10)]
    need(extensions==list(TYPE),"changed resource extensions")
    need(len(written)==(10 if need_writes else 0),"unexpected write count")
    need(need_writes or mode==initial,"short read changes table")
    need(not need_writes or [e[0] for e in written]==[TAB+8*i for i in range(10)],"write addresses")
    return {"consumed_extent":len(zone),"effective_modes":dict(zip(TYPE,mode,strict=True)),
            "mode_store_sites":[e[2] for e in written],"store_count":len(written),
            "stop_pc":hex(exit_pc),"steps":v.steps}, b"".join(v.read(TAB+i,1) for i in range(80))

def run(vmfile,rom,sources):
    factory,vm,data=load(vmfile,rom)
    stock_text=pinned(rom/"NaviDB.dll"/"section_0.bin",TEXT_HASH)
    need(struct.unpack_from("<H",stock_text,0x8eb4)[0]==0xe000,"short-path suffix changed")
    initial=tuple(struct.unpack_from("<I",data,TAB-DATA_BASE+8*i)[0] for i in range(10))
    checked={}
    for idno,p in sources:
        with p.open("rb") as f:
            need(file_digest(f,"sha256").hexdigest()==PINS[idno],"original pin")
            total=p.stat().st_size
            d=at(f,16*BLK,BLK,total)
            need(d[:7]==b"\1CD001\1","not ISO9660 PVD")
            _,extent=directory_record(d[156:156+d[156]],total)
            root=directory(f,extent,total,"ascii")
            files=directory(f,root["DB"][1],total,"ascii")
            off,size,_=files["ZONE.CFG"][1]
            zone=at(f,off,size,total)
        region,tail=parse_zone(zone)
        full=zone[:77]  # actual available input extent; not a ReadFile return/status
        pre=next(i for i,b in enumerate(full) if not 0x41<=b<=0x7a)
        pivot=full.index(32,pre+24)
        need(tuple(full[pivot+i]-48 for i in REL)==tuple(tail[i]-48 for i in SLOTS),"independent offsets diverge")
        expected=tuple(tail[i]-48 for i in SLOTS)
        cut=pivot+29
        observed,state=trial(factory,vm,full,initial,True,SUCCESS_EXIT)
        exact,state2=trial(factory,vm,full[:cut+1],initial,True,SUCCESS_EXIT)
        short,_=trial(factory,vm,full[:cut],initial,False,SHORT_EXIT)
        carried,state3=trial(factory,vm,full[:cut],expected,False,SHORT_EXIT,prior=state)
        need(state==state2==state3,"short path diverged with actual carried state")
        need(tuple(observed["effective_modes"].values())==expected==
             tuple(exact["effective_modes"].values()),"stock mode vector disagrees with actual ZONE digits")
        def filename(k,m):
            need(m in (1,4),"unreviewed NaviDB mode")
            return region+("Z" if m==1 else "")+"."+k
        model_without_configuration={k:filename(k,m) in files for k,m in zip(TYPE,initial,strict=True)}
        model_after_config={k:filename(k,m) in files for k,m in zip(TYPE,expected,strict=True)}
        need(all(model_after_config.values()),"effective name not found on original")
        checked[idno]={"original_bytes":size,"space_cursor":pivot,
                        "full_original_prefix":observed,"minimal_prefix":exact,"one_byte_short_prefix":short,
                        "one_byte_short_with_prior_stock_state":carried,
                        "pvd_names_missing_if_cold_defaults_used":sorted(k for k,v in model_without_configuration.items() if not v),
                        "pvd_effective_names_found":sum(model_after_config.values())}
    need(len(checked)==len(sources),"repeat original")
    return {"scope":"unchanged OEM parser entry after preceding string operation with real ISO prefixes; no file I/O, handles, COM, registration, provider, or graphics through Siemens",
           "lab_read_calls_in_executed_slice":0,"release":"NO_GO","gate1_closed":False,
           "short_path_return_static_only":"from 0x11B9E94: logging, shared close, then MOV #0,r0 at 0x11B9EB4 if calls return normally; native replay stops before logging and does not assert a return",
           "stock_default_modes":dict(zip(TYPE,initial,strict=True)),"source_ids":checked}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("vm",type=Path);p.add_argument("rom",type=Path)
    p.add_argument("originals",nargs="+",metavar="ID=ISO");a=p.parse_args()
    print(json.dumps(run(a.vm,a.rom,[(k,Path(i)) for k,i in (x.split("=",1) for x in a.originals)]),sort_keys=True,indent=2))
