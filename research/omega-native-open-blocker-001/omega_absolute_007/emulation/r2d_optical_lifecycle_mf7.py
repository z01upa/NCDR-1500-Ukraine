"""Live QEMU R2D ATAPI device lifecycle with CPU stopped, not a guest/CE read.

QTest drives the documented generic R2D task-file MMIO. QMP really removes and
reinstalls the exact read-only original file in one process. No original code,
sector buffer, READY state, sense data or FILESYS/CE service is supplied.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import select
import struct
import subprocess
import tempfile
import time
import zlib

from r2d_video_mf7 import HELPER_PIN, MODEL_PINS, BASELINE, require

BENELUX = "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd"
MEDIA_SIZE = 281_085_952
PACKED = "eeb1718fa726253866a3f5d50b7ce999b9bcfd2f02fd978053ecf6a24126dc2c"
UNPACKED = "d0d078360f124fd9d583db7b7ba3eb70e6c6822e5781032130757cd564c053c9"
FIRST_LBA, COUNT, SECTOR = 77809, 7, 2048
SUB_OFFSET, SUB_SIZE = 736, 12740
AT = 0x14001000
CT = 0x1400080C
BSY, DRQ, ERR = 0x80, 8, 1
READY, SENSE = bytes(12), bytes.fromhex("030000001200000000000000")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def file_digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()


class QTest:
    def __init__(self, pathname, proc):
        # Standard QEMU pipe chardev on POSIX: no networking or listeners.
        self.ptype = os.O_RDWR | os.O_NONBLOCK
        self.in_fd = os.open(str(pathname)+".in",self.ptype)
        try:
            self.out_fd = os.open(str(pathname)+".out",self.ptype)
        except BaseException:
            os.close(self.in_fd)
            raise
        self.pending = b""
        self.proc = proc

    def __enter__(self):
        return self

    def __exit__(self, *_):
        os.close(self.in_fd)
        os.close(self.out_fd)

    def receive(self):
        end = time.monotonic()+4
        while b"\n" not in self.pending:
            if self.proc.poll() is not None:
                raise RuntimeError("QEMU exited during QTest")
            remain=max(0,end-time.monotonic())
            if not select.select([self.out_fd],[],[],remain)[0]:
                raise TimeoutError("QTest response wait expired")
            self.pending += os.read(self.out_fd,65536)
            require(len(self.pending)<16384,"unexpected diagnostic line length")
        row,self.pending = self.pending.split(b"\n",1)
        return row.decode("ascii").split()

    def rpc(self,s):
        request=(s+"\n").encode("ascii")
        need=os.write(self.in_fd,request)
        require(need==len(request),"short QTest pipe write")
        for _ in range(16):
            got=self.receive()
            require(got,"QTest returned EOF")
            if got[0]=="IRQ":
                continue
            require(got[0] == "OK" and len(got) in (1,2),f"QTest request refused: {s} {got!r}")
            return int(got[1],0) if len(got)==2 else None
        raise RuntimeError("too many asynchronous events before response")

    def read_reg(self, reg):
        return self.rpc(f"readb {AT+2*reg:#x}")

    def write_reg(self, reg, val):
        require(0<=reg<=7 and 0<=val<=0xff,"unsafe task-file argument")
        self.rpc(f"writeb {AT+2*reg:#x} {val:#x}")

    def wait(self):
        end=time.monotonic()+4
        value=self.read_reg(7)
        while value & BSY:
            if time.monotonic()>end:
                raise TimeoutError("ATAPI BSY persisted")
            value=self.read_reg(7)
        return value

    def setup(self):
        self.rpc(f"writeb {CT:#x} 0x02")     # nIEN: this experiment polls. No IRQ conclusion.
        self.write_reg(6,0xa0)              # first configured device
        self.wait()
        return self.read_reg(5)*256+self.read_reg(4)

    def command(self, cdb, cap):
        require(len(cdb)==12 and 0<=cap<=61440 and cap%2==0,"bad diagnostic command")
        status=self.wait()
        require(not status & DRQ,"previous command left data pending")
        self.write_reg(1,0)
        cnt=max(cap,2)
        self.write_reg(4,cnt&255)
        self.write_reg(5,cnt>>8)
        self.write_reg(7,0xa0)
        ack=self.wait()
        reason=self.read_reg(2)&3
        require(ack & (DRQ|ERR)==DRQ and reason==1,"ATAPI did not accept packet bytes")
        for w in struct.unpack("<6H",cdb):
            self.rpc(f"writew {AT:#x} {w:#x}")
        got=bytearray()
        phases=[]
        for _ in range(96):
            status=self.wait()
            reason=self.read_reg(2)&3
            if not (status & DRQ) or status & ERR:
                require(reason==3 and not status & DRQ,"not a terminal ATAPI status")
                return dict(cdb_hex=cdb.hex(),status=status,reason=reason,
                            error_register=self.read_reg(1),phase_bytes=phases,
                            bytes_received=len(got)), bytes(got)
            require(reason==2,"data phase not device-to-host")
            n=self.read_reg(5)*256+self.read_reg(4)
            require(n>0 and n%2==0 and len(got)+n<=cap,"unbounded ATAPI payload")
            phases.append(n)
            for _ in range(n//2):
                got.extend(struct.pack("<H",self.rpc(f"readw {AT:#x}")))
        raise RuntimeError("unexpected ATAPI phase count")


def sense(q):
    row,b=q.command(SENSE,18)
    require(len(b)==18 and not row["status"] & ERR and b[0]&0x7f in (0x70,0x71),
            "missing fixed-format REQUEST SENSE")
    return {**row,"key":b[2]&15,"asc":b[12],"ascq":b[13]}


def read_command(lba, sectors):
    require(0<=lba<2**32 and 0<sectors<2**16,"bad control LBA or count")
    return b"\x28\0"+lba.to_bytes(4,"big")+b"\0"+sectors.to_bytes(2,"big")+bytes(3)


def actual(q, reference):
    row, data=q.command(read_command(FIRST_LBA,COUNT),COUNT*SECTOR)
    require(row["status"] & ERR==0 and data==reference, "physical-read oracle mismatch")
    stored=data[SUB_OFFSET:SUB_OFFSET+SUB_SIZE]
    plain=zlib.decompress(stored)
    require(len(plain)==21578 and sha(stored)==PACKED and sha(plain)==UNPACKED,
            "p80 identity incorrect")
    return {**row,"whole_window_sha256":sha(data),"p80_stored_sha256":PACKED,
            "p80_independent_host_inflate_sha256":UNPACKED,"host_logical_bytes":len(plain)}


def run(a,qmp_type):
    m=a.iso.resolve()
    require(m.stat().st_size==MEDIA_SIZE and file_digest(m)==BENELUX,"not exact CD_7184")
    with m.open("rb") as f:
        f.seek(FIRST_LBA*SECTOR)
        reference=f.read(COUNT*SECTOR)
    with tempfile.TemporaryDirectory(prefix="mf7-r2d-media-",dir=os.environ.get("TMPDIR")) as t:
        d=Path(t)
        s=d/"q"
        os.mkfifo(str(s)+".in",mode=0o600)
        os.mkfifo(str(s)+".out",mode=0o600)
        command=[a.qemu,"-M","r2d","-S","-nodefaults","-nic","none","-display","none",
                 "-serial","none","-monitor","none","-qmp","stdio","-qtest",
                 f"pipe:{s}","-qtest-log",str(d/"bus.log"),
                 "-drive","if=ide,index=0,media=cdrom,format=raw,readonly=on,file="+str(m).replace(",",",,")]
        if a.qemu_data:
            command += ["-L",a.qemu_data]
        with (d/"qemu.stderr").open("wb") as log:
            p=subprocess.Popen(command,stdout=subprocess.PIPE,stdin=subprocess.PIPE,stderr=log)
        try:
            with qmp_type(p) as mon,QTest(s,p) as q:
                boot = mon.pc()
                require(boot=="0xa0000000","emulated CPU was not at reset")
                def view(expected):
                    ans=next(x for x in mon.do("query-block") if x["device"]=="ide0-cd0")
                    inserted=ans.get("inserted")
                    require(bool(inserted)==expected and (not expected or inserted["ro"]),
                            "unexpected virtual tray/media state")
                    return dict(is_inserted=bool(inserted),read_only=inserted["ro"] if inserted else None,
                                tray_open=ans.get("tray_open"))
                signatures=q.setup()
                require(signatures==0xEB14,"wrong diagnostic drive signatures")
                placed=view(True)
                qdev = next(x["qdev"] for x in mon.do("query-block") if x["device"]=="ide0-cd0")
                require(isinstance(qdev,str) and qdev,"no virtual drive QOM identity")
                initial, init_b=q.command(READY,0)
                require(not init_b and not initial["status"]&ERR,"initial pinned disc not ready")
                a0=actual(q,reference)
                mon.do("blockdev-open-tray",id=qdev)
                mon.do("blockdev-remove-medium",id=qdev)
                ejected=view(False)
                fail, nothing=q.command(READY,0)
                require(not nothing and fail["status"]&ERR,"missing drive did not fail ready")
                reason=sense(q)
                require((reason["key"],reason["asc"])==(2,0x3a),"missing-medium sense was not observed")
                mon.do("blockdev-change-medium",id=qdev,filename=str(m),format="raw",
                       **{"read-only-mode":"read-only"})
                reinserted=view(True)
                attempts=[]
                for _ in range(5):
                    row,b=q.command(READY,0)
                    require(not b,"nondata request gave bytes")
                    if not row["status"]&ERR:
                        attempts.append(dict(ready=row))
                        break
                    attempts.append(dict(failed_ready=row,sense=sense(q)))
                else:
                    raise RuntimeError("real virtual drive did not recover after reinsert")
                require([(r["sense"]["key"],r["sense"]["asc"]) for r in attempts[:-1]]
                        ==[(2,0x3a),(6,0x28)],"unexpected virtual media-change sequence")
                # This command is the actual packet whose construction was
                # witnessed in 006, now sent in a full controller run on ready media.
                exact=bytes.fromhex("5a0000000000000010000000")
                mode_page_zero,reject_data=q.command(exact,16)
                require(not reject_data and mode_page_zero["status"]&ERR,
                        "expected actual controller rejection for the stock CDB")
                see_bad=sense(q)
                require((see_bad["key"],see_bad["asc"],see_bad["ascq"])==(5,0x24,0),
                        "actual invalid-field sense did not agree")
                # Independent positive device-model control, never substituted into OEM.
                supported=bytes.fromhex("5a0001000000000010000000")
                mode_supported,response=q.command(supported,16)
                require(not mode_supported["status"]&ERR and len(response)==16 and response[2]==0x70,
                        "supported actual MODE SENSE response differs")
                mode={"stock_exact":mode_page_zero,"actual_sense":see_bad,
                      "independent_supported":mode_supported,"actual_supported_medium_type":response[2]}
                a1=actual(q,reference)
                require(a0["whole_window_sha256"]==a1["whole_window_sha256"],"reinsert returned unrelated bytes")
                pc_after=mon.pc()
                require(pc_after==boot,"emulated CPU execution unexpectedly occurred")
                stat=next(x for x in mon.do("query-blockstats")
                          if x["device"]=="ide0-cd0")["stats"]
                require(stat["wr_bytes"]==0 and stat["rd_bytes"]>=COUNT*SECTOR,"backend stats did not corroborate read-only control")
        except (OSError,ValueError,RuntimeError,TimeoutError) as e:
            raise RuntimeError(f"{e}; stderr={(d/'qemu.stderr').read_text()[:4500]}") from e
        finally:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
    require(file_digest(m)==BENELUX,"read-only original changed")
    return dict(schema="mf007-qemu-r2d-live-atapi-control-v1",baseline=BASELINE,
                evidence_class="virtual_device_qtest_not_oem_or_fs_read",
                scope="single real QEMU process, CPU paused, actual original optical backend",
                opened_original_read_only=True,original_sha256_before_and_after=BENELUX,
                qemu_executable_sha256=MODEL_PINS["deb13_10.0.13"],actual_sh4_pc_before_after=boot,
                taskfile_signature=hex(signatures),cached_or_injected_bytes=False,
                initially_inserted=placed,initial_ready=initial,initial_read=a0,
                ejected=ejected,empty_test_unit_ready=fail,empty_sense=reason,
                reinserted=reinserted,readiness_after_reinsert=attempts,
                genuine_atapi_mode_controls=mode,read_after_reinsert=a1,
                backend_write_bytes=stat["wr_bytes"],backend_read_floor_verified=True,
                cpu_executed=False,siemens_code_started=False,live_w32a=False,
                native_file_read=False,native_inflate=False,atlas_frame=False,author_admitted=False,
                iso_created=False,release="NO_GO")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("iso",type=Path)
    p.add_argument("qmp_helper",type=Path)
    p.add_argument("--qemu",default="qemu-system-sh4")
    p.add_argument("--qemu-data")
    a=p.parse_args()
    require(file_digest(a.qmp_helper)==HELPER_PIN,"unknown monitor helper")
    actual_path=subprocess.check_output(["which",a.qemu],text=True).strip()
    require(file_digest(Path(actual_path))==MODEL_PINS["deb13_10.0.13"],
            "wrong QEMU executable for reference")
    print(json.dumps(run(a,runpy.run_path(str(a.qmp_helper))["QMP"]),sort_keys=True,indent=2))


if __name__=="__main__":
    main()
