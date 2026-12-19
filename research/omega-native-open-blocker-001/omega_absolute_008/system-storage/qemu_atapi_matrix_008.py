"""Exercise actual R2D PIO optical device with CPU at reset; no OEM or CDFS run."""
from argparse import ArgumentParser
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import runpy
from shutil import which
import subprocess
import sys
from tempfile import TemporaryDirectory

BASE = "547ae45cc486e1aa4175e2dacd371287b5d22064"
QEMU_SHA = "ed81093a5dd25410ee2afbeb39dd6ace2699752316879383835c2b5eb2afeecd"
BASE_MEDIA = "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd"
BASE_EMULATION = "research/omega-native-open-blocker-001"
SECTOR = 2048
SYNTH_COUNT = 837
ERR = 1

def check(yes, why):
    if not yes:
        raise ValueError(why)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def cdb(op, head=(), *, alloc=0, alloc_at=7):
    out = bytearray(12)
    out[0] = op
    for k, v in head:
        out[k] = v
    out[alloc_at:alloc_at+2] = alloc.to_bytes(2, "big")
    return bytes(out)

def mode(page, control=0, dbd=False, alloc=32, subpage=0):
    check(0 <= page <= 63 and 0 <= control <= 3 and 0 <= subpage <= 255,
          "mode selector or page control outside CDB field")
    return cdb(0x5a, ((1,8 if dbd else 0),(2,page | control << 6),(3, subpage)), alloc=alloc)

def read_cd(lba, count=1):
    check(0 <= lba < 2**32 and 0 < count < 2**24, "invalid READ CD extent")
    return b"\xbe\x08"+lba.to_bytes(4,"big")+count.to_bytes(3,"big")+b"\x10\0\0"

def decode_mode(data):
    check(len(data) >= 8, "truncated mode header")
    reported = int.from_bytes(data[:2], "big")+2
    descriptors = int.from_bytes(data[6:8],"big")
    check(reported >= len(data) and descriptors == 0, "malformed mode header/descriptor extent")
    if len(data) == 8:
        return {"declared_total_bytes":reported,"medium_type":data[2],"block_descriptor_length":0}
    check(len(data) >= 10 and not data[8]&0x40 and data[9]+10==reported
          and len(data)==reported,"not a complete single short mode page")
    return {"declared_total_bytes":reported,"medium_type":data[2],"block_descriptor_length":0,
            "returned_page":data[8]&63,"page_body":data[10:].hex()}

def evidence(row, data):
    return {**row, "sha256":sha(data)} if data else row

def run_command(q, c, cap, success=True):
    row,data=q.command(c,cap)
    check(bool(row["status"]&ERR)==(not success),"unexpected terminal status")
    check(success or not data,"target returned data on expected CHECK CONDITION")
    return row,data

def run_sense(q, lib, want_asc):
    row=lib.sense(q)
    check((row["key"],row["asc"],row["ascq"])==(5,want_asc,0),"unexpected real sense reply")
    return row

def position_control(q, lib, medium, n, lba):
    rc,b=run_command(q,cdb(0x25),8)
    blocklen=int.from_bytes(b[4:8],"big")
    check((len(b),int.from_bytes(b[:4],"big"),blocklen)==(8,n-1,SECTOR),"READ CAPACITY disagrees")
    full,toc=run_command(q,cdb(0x43,alloc=20),20)
    check(len(toc)==20 and int.from_bytes(toc[:2],"big")==18 and toc[2:4]==b"\x01\x01"
          and toc[6]==1 and toc[14]==0xaa and int.from_bytes(toc[16:],"big")==n,
          "TOC structure/media reported track extent mismatch")
    with medium.open("rb") as f:
        f.seek(lba*SECTOR)
        ref=f.read(2*SECTOR)
    q10,d10=run_command(q,lib.read_command(lba,2),2*SECTOR)
    qcd,dcd=run_command(q,read_cd(lba,2),2*SECTOR)
    check(d10==dcd==ref and len(ref)==2*SECTOR,"READ CD and READ(10) must agree with read-only bytes")
    shifted,diff=run_command(q,lib.read_command(lba+1,2),2*SECTOR)
    check(len(diff)==len(ref) and diff[:SECTOR]==ref[SECTOR:] and diff!=ref,
          "LBA shift did not select different bytes")
    return {"capacity":evidence(rc,b),"capacity_blocks":n,"block_bytes":blocklen,
            "toc":evidence(full,toc),"first_track":toc[2],"leadout_lba":n,
            "read10":evidence(q10,d10),"read_cd_user_payload":evidence(qcd,dcd),
            "one_block_shift":evidence(shifted,diff)}

def mode_controls(q, lib):
    outcomes={}
    for name,cmd,want_asc in [
        ("exact_stock_page00",mode(0,alloc=16),0x24),
        ("page00_dbd",mode(0,dbd=True,alloc=16),0x24),
        ("page3f_current",mode(63),0x24),
        ("page01_changeable",mode(1,control=1),0x24),
        ("page01_default",mode(1,control=2),0x24),
        ("page01_saved",mode(1,control=3),0x39),
    ]:
        row,_=run_command(q,cmd,32,success=False)
        outcomes[name]={"result":row,"request_sense":run_sense(q,lib,want_asc)}
    response={}
    for name,cmd,n in [
        ("page01_full",mode(1),16),
        ("page01_only_header",mode(1,alloc=8),8),
        ("page01_dbd",mode(1,dbd=True),16),
        ("page01_subpage1",mode(1,subpage=1),16),
        ("page2a_unlocked",mode(0x2a),30),
    ]:
        row,data=run_command(q,cmd,32)
        check(len(data)==n,"wrong actual response length")
        response[name]=data
        outcomes[name]={"result":evidence(row,data),"parsed":decode_mode(data)}
    check(response["page01_full"]==response["page01_dbd"]==response["page01_subpage1"]
          and response["page01_only_header"]==response["page01_full"][:8],
          "allocation/header, descriptor, or subpage control differed")
    lock,_=run_command(q,cdb(0x1e,((4,1),)),0)
    row,locked=run_command(q,mode(0x2a),32)
    unlocked=response["page2a_unlocked"]
    check([i for i,(a,b) in enumerate(zip(locked,unlocked)) if a!=b]==[14]
          and len(locked)==len(unlocked) and locked[14]^unlocked[14]==2 and locked[14]&2,
          "PREVENT MEDIA REMOVAL not reflected by capabilities page lock bit")
    unlock,_=run_command(q,cdb(0x1e),0)
    row2,unlocked_again=run_command(q,mode(0x2a),32)
    check(unlocked_again==unlocked,"allow did not restore capabilities payload")
    outcomes["capability_lock_control"]={"prevent":lock,"locked":evidence(row,locked),
            "allow":unlock,"unlocked_again":evidence(row2,unlocked_again),
            "changed_byte_offset":14,"changed_bit_mask":2}
    return outcomes

@contextmanager
def boot(qemu,qdata,medium,work,lib,qmp_type):
    base=work/"pio"
    for suffix in (".in",".out"):
        os.mkfifo(str(base)+suffix,0o600)
    args=[str(qemu),"-M","r2d","-S","-nodefaults","-nic","none","-display","none","-serial","none",
          "-monitor","none","-qmp","stdio","-L",str(qdata),"-qtest",f"pipe:{base}",
          "-qtest-log",str(work/"bus.log"),
          "-drive","if=ide,index=0,media=cdrom,format=raw,readonly=on,file="+str(medium).replace(",",",,")]
    with (work/"qemu.log").open("wb") as err:
        p=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err)
    try:
        with qmp_type(p) as mon,lib.QTest(base,p) as q:
            pc=mon.pc()
            check(pc=="0xa0000000" and mon.do("query-status")["running"] is False
                  and q.setup()==0xeb14,"not reset R2D ATAPI")
            yield q,mon,pc
            check(mon.pc()==pc and mon.do("query-status")["running"] is False,"guest execution is outside scope")
    except (OSError,RuntimeError,ValueError,StopIteration) as exc:
        raise RuntimeError(f"{exc}; QEMU: {(work/'qemu.log').read_text()[:4000]}") from exc
    finally:
        p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()

def synthetic(path):
    with path.open("wb") as f:
        for lba in range(SYNTH_COUNT):
            f.write(hashlib.shake_256(b"MF008 raw-sector control\0"+lba.to_bytes(4,"big")).digest(SECTOR))

def run(repo,qemu,qdata,original=None):
    check(subprocess.check_output(["git","-C",str(repo),"rev-parse","HEAD"],text=True).strip()==BASE,
          "not exact OMEGA 007 checkout")
    emulator=repo/BASE_EMULATION
    from_dir=emulator/"omega_absolute_007"/"emulation"
    sys.path.insert(0,str(from_dir))
    try:
        import r2d_optical_lifecycle_mf7 as lib
    finally:
        sys.path.pop(0)
    helper=emulator/"genesis_002"/"emulation.py"
    check(digest(helper)==lib.HELPER_PIN and digest(qemu)==QEMU_SHA,"emulator/monitor helper not pinned")
    qmp_type=runpy.run_path(str(helper))["QMP"]
    with TemporaryDirectory(prefix="mf8-opti-") as d:
        work=Path(d)
        medium=original.resolve() if original else work/"sectors.raw"
        if not original:
            synthetic(medium)
        before=digest(medium)
        check(not original or before==BASE_MEDIA,"not the exact original BeNeLux CD_7184")
        n,rem=divmod(medium.stat().st_size,SECTOR)
        check(rem==0 and n>4,"incorrect physical optical extent")
        with boot(qemu,qdata,medium,work,lib,qmp_type) as (q,mon,pc):
            row,empty=run_command(q,bytes(12),0)
            check(empty==b"","unexpected TEST UNIT READY data")
            block=next(x for x in mon.do("query-block") if x["device"]=="ide0-cd0")
            check(block["inserted"]["ro"] is True, "virtual medium is writable")
            modes=mode_controls(q,lib)
            actual=position_control(q,lib,medium,n,77809 if original else 149)
            stats=next(x["stats"] for x in mon.do("query-blockstats") if x["device"]=="ide0-cd0")
            check(stats["wr_bytes"]==0 and stats["rd_bytes"]>=4*SECTOR, "backend read/write counter mismatch")
        check(digest(medium)==before,"input media bytes changed")
    return {"schema":"mf008-real-qemu-r2d-atapi-mode-matrix-v1","base":BASE,
            "qemu_sha256":QEMU_SHA,"media_sha256":before,"media_bytes":n*SECTOR,
            "media_kind":"unmodified_benelux" if original else "synthetic_raw_sectors_no_filesystem",
            "backend_write_bytes":stats["wr_bytes"],"mmio_atapi_ready":row,
            "pc_at_reset_before_after":pc,"live_qemu_device":True,
            "phase":"virtual_hardware_no_cpu_execution","guest_cpu_executed":False,
            "siemens_executed":False,"windows_ce_boot":False,"w32a_registered":False,
            "cdfs_mounted":False,"stock_file_handle_observed":False,"system_acceptance":[],
            "manufacturer_page_fabricated":False,"iso_created":False,"mode_controls":modes,
            "read_controls":actual,"release":"NO_GO"}

def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("baseline",type=Path)
    p.add_argument("--qemu",required=True)
    p.add_argument("--qemu-data",required=True,type=Path)
    p.add_argument("--benelux",type=Path)
    a=p.parse_args()
    q=which(a.qemu)
    check(q,"missing qemu-system-sh4 binary")
    print(json.dumps(run(a.baseline.resolve(),Path(q),a.qemu_data,a.benelux),indent=2,sort_keys=True))

if __name__=="__main__":
    main()
