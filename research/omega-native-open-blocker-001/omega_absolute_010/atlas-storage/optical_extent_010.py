"""Read exact BeNeLux feature bytes through real R2D PIO (or host oracle only).

ISO9660 traversal is an independent bounded host parser; detached stock CDFS
window/copy and DEFLATE leaves consume the genuine bytes. The QEMU guest stays
stopped. No OEM command or medium reply is patched, no file handle is invented.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import importlib
import json
import os
from pathlib import Path
import runpy
import struct
import sys
from tempfile import TemporaryDirectory
import zlib

from atlas_pipeline_010 import digest, hx, need

SECTOR = 2048
DISC_SIZE = 281085952
BNL = "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd"
Q_PIN = "ed81093a5dd25410ee2afbeb39dd6ace2699752316879383835c2b5eb2afeecd"
LEVEL, CELL, DIR_RECORD_SIZE = 1, 53586, 10
POS, WINDOW, COUNT = 0x16000000,0x16100000,0x16200000

@dataclass(frozen=True)
class Extent:
    name: str
    lba: int
    size: int
    directory: bool

def dual(data, off, n):
    need(off>=0 and n in (2,4) and off+2*n<=len(data),"dual value extent")
    a=int.from_bytes(data[off:off+n],"little")
    b=int.from_bytes(data[off+n:off+2*n],"big")
    need(a==b,"ISO byte-order mirrors disagree")
    return a

def extent(data, block_count):
    need(34<=len(data)<=255 and data[0]==len(data) and data[32]>0
         and 33+data[32]<=len(data),"ISO directory entry extent")
    # Scope is a single unextended, non-interleaved extent. Never interpret
    # an unreviewed extended layout as contiguous resources.
    need(data[1]==data[26]==data[27]==0 and not data[25]&0x80 and dual(data,28,2)==1,
         "ISO entry outside supported single-extent subset")
    name=data[33:33+data[32]].decode("ascii").split(";",1)[0]
    lba,size=dual(data,2,4),dual(data,10,4)
    need(16<=lba<block_count and 0<=size<=(block_count-lba)*SECTOR,"member outside medium")
    return Extent(name,lba,size,bool(data[25]&2))

def root_sectors(pvd, block_count):
    need(len(pvd)==SECTOR and pvd[:7]==b"\x01CD001\x01"
         and dual(pvd,128,2)==SECTOR and dual(pvd,80,4)==block_count,
         "unexpected primary descriptor/block extent")
    r=extent(pvd[156:156+pvd[156]],block_count)
    need(r.name=="\0" and r.directory,"bad root directory")
    return r

def entries(raw, block_count):
    result={}
    at=0
    while at<len(raw):
        n=raw[at]
        if n==0:
            end=min(len(raw),(at//SECTOR+1)*SECTOR)
            need(not any(raw[at:end]),"nonzero ISO directory padding")
            at=end
            continue
        need(at+n<=len(raw) and at%SECTOR+n<=SECTOR,"record crosses sector")
        item=extent(raw[at:at+n],block_count)
        at+=n
        if item.name in ("\0","\1"):
            continue
        need(item.name not in result,"ambiguous ISO member name")
        result[item.name]=item
    return result

def lookup(sectors, block_count):
    def directory(item,label):
        need(item.directory and 0<item.size<=12*SECTOR,"unexpected ISO directory size")
        units=(item.size+SECTOR-1)//SECTOR
        return entries(sectors(item.lba,units,label)[:item.size],block_count)
    root=root_sectors(sectors(16,1,"PVD"),block_count)
    db=directory(root,"root-directory")["DB"]
    items=directory(db,"DB-directory")
    features,graph,zone=(items[n] for n in ("BNLZ.FEA","BNLZ.MP0","ZONE.CFG"))
    need(not any(e.directory for e in (features,graph,zone)),"resource is a directory")
    return features,graph,zone

def cdfs_read(make_cdfs, out, stack, sectors, host, entry, offset, size, label):
    """Execute only the numerical window and copy leaves, not a file handle."""
    need(not entry.directory and 0<=offset<=entry.size-size and 0<size<=32768,"resource range")
    def setup_numbers(vm):
        vm.put(POS,struct.pack("<I",offset))
        vm.put(stack+0x44,struct.pack("<I",size))
    numeric=make_cdfs()
    numeric.run(b"",entry=0x874422,stop_at=0x874446,allowed=(0x874422,0x874444),
                abi=dict(r13=POS,r9=entry.lba),setup=setup_numbers,budget=64)
    r=numeric.regs()
    address,n,span=r["r10"],r["r9"],r["r8"]
    need((address,n,span)==(entry.lba+offset//SECTOR,
                           (offset+size)//SECTOR-offset//SECTOR+1,n*SECTOR)
         and 1<=n<=18,"stock CDFS numerical extent changed")
    raw=sectors(address,n,label)
    need(len(raw)==span,"incomplete physical read")
    def setup_copy(vm):
        vm.put(WINDOW,raw)
        vm.put(COUNT,bytes(4))
        vm.put(stack+0x14,struct.pack("<I",WINDOW))
        vm.put(stack+0x40,struct.pack("<I",out))
    copy=make_cdfs()
    payload,_=copy.run(b"",entry=0x874490,stop_at=0x8744B8,
                       abi=dict(r4=offset%SECTOR,r5=offset%SECTOR,
                                r6=entry.size-(address-entry.lba)*SECTOR,r7=size,r12=COUNT),
                       setup=setup_copy,allowed=(0x874490,0x8744B6),budget=6000000,output_size=size)
    consumed,=struct.unpack("<I",copy.read(COUNT,4))
    need(consumed==size and len(payload)==size
         and payload==host.read(entry.lba*SECTOR+offset,size)
         and payload==raw[offset%SECTOR:offset%SECTOR+size],
         "independent resource interval differs from stock CDFS output")
    return payload,dict(file_byte_offset=offset,start_lba=address,block_count=n,
                        logical_count=consumed,sha256=hx(payload),
                        native_window_steps=numeric.steps,native_copy_steps=copy.steps)

def member_cell(reader,sectors,host,feature,zone):
    def read(entry,at,n,label):
        return reader(sectors,host,entry,at,n,label)
    cfg,zone_receipt=read(zone,0,zone.size,"zone-config")
    need(cfg.split()[-1][15:16]==b"3","not exact bounded mode-3 FEA")
    head,head_receipt=read(feature,0,100+4*76,"fea-header")
    need(head.startswith(b"(*$SIEMENS&^)") and head[64:66]==b"08"
         and struct.unpack_from(">I",head,88)[0]==4,"FEA mode-3 descriptor extent")
    off=100+76*LEVEL
    nx,ny=struct.unpack_from(">ii",head,off+24)
    cat,=struct.unpack_from(">I",head,off+72)
    min_body=cat+(nx*ny+1)*DIR_RECORD_SIZE
    need((nx,ny)==(428,334) and CELL+1<nx*ny and 404<=cat<min_body<feature.size,
         "L1 catalogue boundary")
    descriptor,dir_receipt=read(feature,cat+CELL*DIR_RECORD_SIZE,14,"fea-cell-directory")
    start,wanted,count,end=struct.unpack(">IIHI",descriptor)
    need(min_body<=start<end<=feature.size and 6<end-start<wanted<=32768 and 1<=count<=2048,
         "L1 compressed payload extent")
    packed,block_receipt=read(feature,start,end-start,"fea-cell")
    return packed,wanted,count,start,dict(zone=zone_receipt,header=head_receipt,
                                          directory=dir_receipt,cell=block_receipt)

def inflate_with_native_provenance(make,unpack_zmember,out,stack,stored,logical):
    """Observe actual OEM output buffers emitted by untouched decoder leaves."""
    observed=[]
    def factory():
        vm=make()
        orig=vm.run
        def capture(row,**kw):
            result=orig(row,**kw)
            if kw.get("entry")==0x10ACEAC:  # actual compressed code-worker output
                total,=struct.unpack("<I",vm.read(0x16000014,4))  # z_stream total_out
                need(0<=total<=len(result[0]),"unexpected stock inflate output count")
                observed.append(result[0][:total])
            return result
        vm.run=capture
        return vm
    receipt=unpack_zmember(factory,out,stack,stored,logical)
    exact=b"".join(observed)
    need(len(exact)==logical
         and len(observed)==len(receipt["blocks"])
         and [len(row) for row in observed]==[b["output_extent"] for b in receipt["blocks"]]
         and hx(exact)==receipt["output_sha256"] and exact==zlib.decompress(stored),
         "stock decoder buffers differ from independent zlib")
    return exact,receipt

def optical_session(stage,iso,host,qemu,qdata,reader):
    need(bool(qemu)==bool(qdata),"specify both frozen QEMU binary and data directory")
    if qemu is None:
        log=[]
        def sectors(lba,n,label):
            raw=host.read(lba*SECTOR,n*SECTOR)
            log.append(dict(lba=lba,blocks=n,label=label,sha256=hx(raw)))
            return raw
        fea,mp0,zone=lookup(sectors,DISC_SIZE//SECTOR)
        packed,logical,count,start,receipts=member_cell(reader,sectors,host,fea,zone)
        return (packed,logical,count,start,receipts,fea,mp0,
                dict(path="read-only host sector control; not QEMU",sector_operations=log))
    sys.path[:0]=[str(stage/"omega_absolute_008/system-storage"),
                  str(stage/"omega_absolute_007/emulation")]
    mode=importlib.import_module("qemu_atapi_matrix_008")
    r2d=importlib.import_module("r2d_optical_lifecycle_mf7")
    need(digest(qemu)==Q_PIN and digest(stage/"genesis_002/emulation.py")==r2d.HELPER_PIN,
         "wrong QEMU executable/monitor helper")
    qmp=runpy.run_path(str(stage/"genesis_002/emulation.py"))["QMP"]
    with TemporaryDirectory(prefix="atlas10-optical-") as tmp:
        with mode.boot(qemu,qdata,iso.resolve(),Path(tmp),r2d,qmp) as (q,monitor,pc):
            def info():
                return next(e for e in monitor.do("query-block") if e["device"]=="ide0-cd0")
            slot=info()
            need(slot["inserted"]["ro"] and isinstance(slot["qdev"],str),"invalid original QEMU block backend")
            node=slot["qdev"]
            observations=[]
            def make_read(log):
                def sectors(lba,n,label):
                    need(0<=lba<137249 and 1<=n<=18 and lba+n<=137249,"bounded READ(10)")
                    response,data=mode.run_command(q,r2d.read_command(lba,n),n*SECTOR)
                    need(len(data)==n*SECTOR and data==host.read(lba*SECTOR,n*SECTOR),
                         "genuine taskfile payload differs from independent pinned input")
                    log.append(dict(lba=lba,blocks=n,label=label,sha256=hx(data),atapi=response))
                    return data
                return sectors
            cap,cap_data=mode.run_command(q,mode.cdb(0x25),8)
            need(cap_data==struct.pack(">II",137248,SECTOR),"READ CAPACITY differs from pinned extent")
            fea,mp0,zone=lookup(make_read(observations),137249)
            first=member_cell(reader,make_read(observations),host,fea,zone)
            monitor.do("blockdev-open-tray",id=node)
            monitor.do("blockdev-remove-medium",id=node)
            need(not info().get("inserted") and info().get("tray_open") is True,"virtual tray did not eject")
            lba=first[4]["cell"]["start_lba"]
            fail,none=mode.run_command(q,r2d.read_command(lba,1),SECTOR,success=False)
            missing=r2d.sense(q)
            need(not none and (missing["key"],missing["asc"],missing["ascq"])==(2,58,0),
                 "no-media contrast unexpectedly delivered sector bytes")
            monitor.do("blockdev-change-medium",id=node,filename=str(iso.resolve()),format="raw",
                       **{"read-only-mode":"read-only"})
            need(info()["inserted"]["ro"] and not info().get("tray_open"),"read-only reinsert failed")
            ready=[]
            for _ in range(5):
                status,result=q.command(bytes(12),0)
                need(not result,"TEST UNIT READY returned unexpected bytes")
                if status["status"]&1==0:
                    ready.append(dict(result=status))
                    break
                ready.append(dict(result=status,sense=r2d.sense(q)))
            else:
                raise ValueError("real target not ready after reinsert")
            again=[]
            f2,m2,z2=lookup(make_read(again),137249)
            second=member_cell(reader,make_read(again),host,f2,z2)
            need((f2,m2,z2)==(fea,mp0,zone) and first==second and again==observations,
                 "fresh device reads after reinsert differed")
            # Standard does not require vendor page 00. Never manufacture it.
            page0,_=mode.run_command(q,mode.mode(0,alloc=16),16,success=False)
            mode_sense=mode.run_sense(q,r2d,0x24)
            page1,page1bytes=mode.run_command(q,mode.mode(1,alloc=16),16)
            ms=mode.decode_mode(page1bytes)
            need(ms["medium_type"]==0x70,"pinned known medium-type contradiction changed")
            stats=next(e["stats"] for e in monitor.do("query-blockstats") if e["device"]=="ide0-cd0")
            need(stats["wr_bytes"]==0
                 and stats["rd_bytes"]>=sum(x["blocks"]*SECTOR for x in observations),
                 "genuine backend I/O counters disagree")
    op=dict(path="pinned QEMU R2D real PIO; CPU at reset; host ISO9660 parser, not live CDFS",
            qemu_sha256=Q_PIN,pc_before_after=pc,readonly_guest_backend=True,read_capacity=cap,
            read_after_reinsert_identical=True,sector_operations=observations,
            ejected_read_result=fail,ejected_read_sense=missing,reinsert_ready_controls=ready,
            mode_sense_00_result=page0,mode_sense_00_sense=mode_sense,
            independently_supported_mode_sense_01=page1,observed_medium_type_01=ms["medium_type"],
            medium_type_reports_closed_empty_despite_readable_data=True,
            substitute_mode_sense_sent_to_siemens=False,oem_mode_pages_invented=False)
    return (*first,fea,mp0,op)

def original_rows(repo,stage,shared,decoded,modules,iso,qemu,qemu_data):
    need(iso.stat().st_size==DISC_SIZE and digest(iso)==BNL,"wrong BeNeLux input")
    stage_root,f8,f5,vm,helpers=shared.context(repo,modules)
    need(stage_root==stage,"helper root changed")
    records=helpers[3]
    sys.path[:0]=[str(stage/"genesis_001"),str(stage/"h22_process")]
    from native_physical import vm_support
    from physical_witness import StockISO
    make_cdfs,make_inflate,unpack_zmember,_,out,stack=vm_support(stage,stage/"one_road",decoded)
    with iso.open("rb") as f:
        host=StockISO(f)
        old=host.entries(host.entries(host.root)["DB"])
        def reader(sectors,h,entry,at,n,label):
            return cdfs_read(make_cdfs,out,stack,sectors,h,entry,at,n,label)
        stored,logical,count,start,receipts,fea,mp0,bus=optical_session(stage,iso,host,qemu,qemu_data,reader)
        need(old["BNLZ.FEA"][1:3]==(fea.lba,fea.size) and old["BNLZ.MP0"][1:3]==(mp0.lba,mp0.size),
             "independent ISO9660 directory disagree")
        need(hx(host.file(old["BNLZ.FEA"]))==shared.ORIG_FEA,"whole-file independent FEA hash changed")
        # The same file request shifted by one byte cannot share this zlib
        # framing; negative uses untouched bytes from the read-only oracle.
        shifted=host.file(old["BNLZ.FEA"],start-1,len(stored))
        need(shifted!=stored and shifted[:2]!=b"\x78\xda","non-discriminating shift negative")
        try:
            zlib.decompress(shifted)
        except zlib.error:
            pass
        else:
            raise ValueError("shift accepted by zlib")
    native,dec=inflate_with_native_provenance(make_inflate,unpack_zmember,out,stack,stored,logical)
    last=json.loads((stage/"omega_absolute_009/atlas/ORIGINAL-SHARED-PLANE-009.json").read_bytes())["source"]
    need(last["level"]==LEVEL and last["cell"]==CELL and last["source_records"]==count
         and last["native_cell"]["output_sha256"]==hx(native)
         and last["native_cell"]["packed_sha256"]==hx(stored),"not exact prior original control cell")
    need(digest(iso)==BNL,"read-only input mutated during use")
    selected=[]
    exclude=Counter()
    for index,(k,f,sub,n,_,_,mask,a,_,z) in enumerate(records(native,count)):
        if 2<=n<=96 and mask&1 and ((k in shared.PALETTE and f==3)
                                    or (k==190 and f==2 and sub&255 in (0,1,2))):
            selected.append((index,native[a:z],mask))
        else:
            exclude[f"{k}/{f}"]+=1
    return dict(explicit_input_kind="pinned_original_cd7184",iso_sha256=BNL,
                fea_sha256=shared.ORIG_FEA,fea_lba=fea.lba,mp0_lba=mp0.lba,level=LEVEL,cell=CELL,
                source_records=count,excluded_wire_kind_flags=dict(exclude),stock_cdfs_copy_windows=receipts,
                stock_native_output_used_for_feature_parse=True,native_deflate=dec,
                shifted_interval_sha256=hx(shifted),shifted_interval_rejected_by_zlib=True,
                device=bus),selected,f8,f5,vm
