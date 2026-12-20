#!/usr/bin/env python3
"""Observe the unchanged ordinary Atlas text context lookup, not a surface."""
from argparse import ArgumentParser
import json
from pathlib import Path
import struct
import sys

from atlas_l15 import BASE, FEA, ISO, STATUS, CONTEXT, QUEUE, STR, load_inputs, need, sha, source_packet, viewport

LOOKUP=(0x1047db8,0x1047dee)
PROVIDER=(CONTEXT,0x100ae5a)
COUNT_WORD=0x1134784
BEFORE_CONTEXT_USE=0x1074d50


def observe(vm,f5,packet):
    x,y,style,args,text=packet
    def init(w):
        w.put(STR,text.ljust(41,b"\0"))
        w.put(f5.STACK+16,struct.pack("<5i",*args))
    accessed=[]
    original_read=vm.read
    def tracked(addr,n):
        data=original_read(addr,n)
        if addr==COUNT_WORD and n==4 and vm.pc==0x1047dbe:
            accessed.append((vm.pc,int.from_bytes(data,"little")))
        return data
    vm.read=tracked
    try:
        vm.run(b"",entry=QUEUE,stop_at=BEFORE_CONTEXT_USE,allowed=(QUEUE,0x1074d4e),
               allowed_extra=((0xff8700,0xff8914),f5.CORE,LOOKUP,PROVIDER),setup=init,
               abi={"r4":x,"r5":y,"r6":STR,"r7":style},output_size=0,budget=1300)
    finally:
        vm.read=original_read
    r=vm.regs()
    expected=text[:40].rstrip(b" ")+b"\0"
    need(accessed==[(0x1047dbe,0)] and r["r0"]==0 and
         vm.read(r["r15"]+0x24,len(expected))==expected,
         "unseeded context access returned a different result")
    return dict(retired_queue_intake_and_context_lookup=True,lookup_returned=0,
                ordinary_object_catalog_count_witness=accessed[0][1],
                not_entered_first_context_dereference=hex(BEFORE_CONTEXT_USE),
                copied_text_sha256=sha(expected),steps=vm.steps,
                graphic_object_created=False,graphic_queue_published=False)


def experiment(repo,modules,iso):
    f5,tl,vm,labels=load_inputs(repo,modules,iso)
    results=[]
    for index in (0,4,8):
        lev,idx,i,row,_=labels[index]
        pt=struct.unpack_from(">2i",row,len(row)-8)
        packet,_,_=source_packet(vm,f5,tl,row,viewport(pt,512,0,f5))
        need(packet is not None,"no exact original label input")
        results.append(dict(level=lev,cell=idx,row=i,**observe(vm,f5,packet)))
    return dict(schema="omega015-detached-ordinary-text-graphics-context-null-v1",
                base_commit=BASE,original_iso_sha256=ISO,source_fea_sha256=FEA,status=STATUS,
                tested_labels=results,live_atlas=False,gates_promoted=[],media_created=False)


def main(argv=None):
    p=ArgumentParser(description=__doc__)
    for k in ("repo","modules","original"):
        p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args(argv)
    try:
        d=experiment(a.repo.resolve(strict=True),a.modules.resolve(strict=True),a.original.resolve(strict=True))
    except (ValueError,OSError,KeyError) as e:
        print("atlas_context_015:",e,file=sys.stderr);return 2
    print(json.dumps(d,sort_keys=True,indent=2))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
